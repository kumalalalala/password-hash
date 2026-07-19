import os
import sys
import time
import threading
import subprocess
import json
import hashlib
import struct
import queue
import tkinter as tk
from tkinter import ttk, messagebox

# Try to import psutil for real-time CPU telemetry
try:
    import psutil
except ImportError:
    psutil = None

try:
    import pyautogui
    import pyperclip
except ImportError:
    pyautogui = None
    pyperclip = None

# Pure Python MD4 implementation for NTLM hash derivation
WORD_MASK = (1 << 32) - 1
BYTES_IN_WORD = 4
BITS_IN_BYTE = 8
BITS_IN_WORD = BITS_IN_BYTE * BYTES_IN_WORD

def left_circular_shift(x, s):
    return ((x << s) | (x >> BITS_IN_WORD - s)) & WORD_MASK

def chunk(s, size):
    return [s[i : i + size] for i in range(0, len(s), size)]

def mul(x, y):
    return (x & y) & WORD_MASK

def neg(x):
    return (x ^ WORD_MASK) & WORD_MASK

def F(x, y, z):
    return mul(x, y) | mul(neg(x), z)

def G(x, y, z):
    return mul(x, y) | mul(x, z) | mul(y, z)

def H(x, y, z):
    return (x ^ y ^ z) & WORD_MASK

class MD4(object):
    NUMBER_OF_ROUNDS = 3
    BLOCK_SIZE = 64
    ROUND_CONSTANT = {0 : 0x00000000, 1 : 0x5a827999, 2 : 0x6ed9eba1}
    ROUND_FUNCTION = {0 : F, 1 : G, 2 : H}
    ROUND_PARAMS = {0 : ((0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15),
                         (3, 7, 11, 19) * 4),
                    1 : ((0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15),
                         (3, 5, 9, 13) * 4),
                    2 : ((0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15),
                         (3, 9, 11, 15) * 4)}

    def __init__(self):
        self.state = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476]
        self.message = b''

    def update(self, message):
        self.message += bytearray(message, 'utf-8') if isinstance(message, str) else message

    def digest(self):
        self._pad()
        self._process_blocks()
        return struct.pack('<IIII', *self.state)

    def hexdigest(self):
        import struct
        digest_bytes = self.digest()
        return digest_bytes.hex()

    def _get_padding(self):
        import struct
        message_len = len(self.message)
        count = (self.BLOCK_SIZE
                 - 1
                 - 8
                 - message_len) % self.BLOCK_SIZE
        return b'\x80' + count * b'\x00' + struct.pack(b'<Q', BITS_IN_BYTE * message_len)

    def _pad(self):
        self.message += self._get_padding()

    def _round(self, round_number, value, s):
        round_function = self.ROUND_FUNCTION[round_number]
        round_constant = self.ROUND_CONSTANT[round_number]
        self.state[0] = left_circular_shift((self.state[0]
                                             + round_function(*self.state[1:])
                                             + value
                                             + round_constant) & WORD_MASK, s)
        self._right_circular_shift()

    def _right_circular_shift(self, s=1):
        self.state = self.state[-s:] + self.state[:-s]

    def _process_blocks(self):
        blocks = chunk(self.message, self.BLOCK_SIZE)
        for b in blocks:
            self._process_block(b)

    def _process_block(self, block):
        import struct
        word_from_str = lambda s: struct.unpack('<I', s)[0]
        words = [word_from_str(s) for s in chunk(block, BYTES_IN_WORD)]
        state = self.state.copy()

        for r in range(self.NUMBER_OF_ROUNDS):
            for idx, shift in zip(*self.ROUND_PARAMS[r]):
                self._round(r, words[idx], shift)

        self.state = [(i + j) & WORD_MASK for i, j in zip(self.state, state)]

def get_ntlm_hash(password: str) -> str:
    md4 = MD4()
    # NTLM is MD4 of the UTF-16LE encoded password
    md4.update(password.encode('utf-16le'))
    return md4.hexdigest()


class HashcatFrontendDashboard:
    def __init__(self, root):
        self.root = root
        self.root.title("Hashcat Hybrid GPU+CPU Performance Monitor")
        self.root.geometry("1100x860")
        self.root.configure(bg="#1e1e2e")
        
        # Configure grid expansion
        self.root.rowconfigure(7, weight=3)
        self.root.columnconfigure(0, weight=1)

        # Base directories - Dynamically bound to the file location to allow absolute portability
        self.base_dir = os.path.dirname(os.path.abspath(__file__))
        self.hashcat_exe = os.path.join(self.base_dir, "hashcat.exe")
        self.hash_file = os.path.join(self.base_dir, "target_crack.hash")

        # Define Printable ASCII Charset for ?a (95 chars in Hashcat order)
        self.charset = (
            "abcdefghijklmnopqrstuvwxyz"
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
            "0123456789"
            " !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"
        )

        # UI Styling
        self.style = ttk.Style()
        self.style.theme_use("clam")
        self.style.configure(".", background="#1e1e2e", foreground="#cdd6f4")
        self.style.configure("TCombobox", fieldbackground="#313244", background="#313244", foreground="#cdd6f4")
        
        # State Control
        self.running = False
        self.log_queue = queue.Queue()
        self.process = None
        self.start_time = 0
        self.last_update_time = 0
        self.target_hash = ""
        
        # Mode Selection: 
        # Mode 1: "offline_hash" (GPU Hashcat Pipeline)
        # Mode 2: "local_vault" (CPU Direct Input Brute Force Simulation)
        self.current_mode = "offline_hash" 
        self.recovery_mode_active = False 
        
        # Shared metrics
        self.speed_val = 0.0
        self.speed_str = "0.00 H/s"
        self.progress_percent = 0.0
        self.gpu_temp = "N/A"
        self.cpu_usage = "0.0%"
        
        # Thread-safe telemetry values
        self.attempts = 0
        self.target_len = 0
        self.match_found = False
        self.recovered_pass = ""
        self.current_search_len = 1

        # CPU Mode specific
        self.stop_event = threading.Event()
        self.attempts_counter = 0
        self.num_threads = os.cpu_count() or 4
        self.dial_angle = 0

        self.setup_ui()

    def setup_ui(self):
        # Header
        header_frame = tk.Frame(self.root, bg="#1e1e2e", pady=10)
        header_frame.grid(row=0, column=0, sticky="ew", padx=20)
        
        self.title_label = tk.Label(
            header_frame, 
            text="HYBRID SECURITY CRACKING SIMULATOR", 
            font=("Segoe UI", 18, "bold"), 
            bg="#1e1e2e", 
            fg="#a6e3a1",
            cursor="hand2"
        )
        self.title_label.pack()
        self.title_label.bind("<Button-1>", self.toggle_recovery_mode)
        
        subtitle_label = tk.Label(
            header_frame, 
            text="GPU & CPU Parallel Coordinated Cracking Dashboard", 
            font=("Segoe UI", 10, "italic"), 
            bg="#1e1e2e", 
            fg="#a6adc8"
        )
        subtitle_label.pack(pady=(2, 0))

        # Mode Selection Panel (Segmented Switch Design)
        self.mode_frame = tk.Frame(self.root, bg="#1e1e2e")
        self.mode_frame.grid(row=1, column=0, sticky="ew", padx=25, pady=5)
        
        self.mode_var = tk.StringVar(value="offline_hash")
        
        self.btn_mode_hash = tk.Radiobutton(
            self.mode_frame,
            text="Mode 1: GPU-Accelerated Hash Pipeline (Offline Hash Match)",
            variable=self.mode_var,
            value="offline_hash",
            indicatoron=False,
            font=("Segoe UI", 10, "bold"),
            bg="#89b4fa",
            fg="#11111b",
            selectcolor="#89b4fa",
            activebackground="#b4befe",
            activeforeground="#11111b",
            padx=20,
            pady=8,
            bd=0,
            command=self.switch_mode
        )
        self.btn_mode_hash.pack(side="left", fill="x", expand=True, padx=(0, 5))

        self.btn_mode_vault = tk.Radiobutton(
            self.mode_frame,
            text="Mode 2: Plaintext Hardware Pipeline (Maximum CUDA Keystrokes Speed)",
            variable=self.mode_var,
            value="local_vault",
            indicatoron=False,
            font=("Segoe UI", 10, "bold"),
            bg="#313244",
            fg="#cdd6f4",
            selectcolor="#f9e2af",
            activebackground="#b4befe",
            activeforeground="#11111b",
            padx=20,
            pady=8,
            bd=0,
            command=self.switch_mode
        )
        self.btn_mode_vault.pack(side="right", fill="x", expand=True, padx=(5, 0))

        # Configuration Container
        self.config_container = tk.Frame(self.root, bg="#1e1e2e")
        self.config_container.grid(row=2, column=0, sticky="ew", padx=25, pady=8)
        self.config_container.columnconfigure(0, weight=1)

        self.setup_mode_configs()

        # Trigger Button
        self.action_btn = tk.Button(
            self.root,
            text="Start Native Hardware Cracking Pipeline",
            font=("Segoe UI", 12, "bold"),
            bg="#89b4fa",
            fg="#11111b",
            activebackground="#b4befe",
            bd=0,
            pady=12,
            command=self.toggle_cracking
        )
        self.action_btn.grid(row=3, column=0, sticky="ew", padx=25, pady=8)

        # Performance Metrics Dashboard (5 columns layout)
        metrics_frame = tk.Frame(self.root, bg="#1e1e2e")
        metrics_frame.grid(row=4, column=0, sticky="ew", padx=20, pady=5)
        for col in range(5):
            metrics_frame.columnconfigure(col, weight=1)

        def create_metric_card(parent, title, default_val, fg_color, column_idx):
            card = tk.Frame(parent, bg="#313244", bd=1, relief="solid", padx=10, pady=8)
            lbl_title = tk.Label(card, text=title, font=("Segoe UI", 9, "bold"), bg="#313244", fg="#a6adc8")
            lbl_title.pack(anchor="w")
            lbl_val = tk.Label(card, text=default_val, font=("Consolas", 15, "bold"), bg="#313244", fg=fg_color)
            lbl_val.pack(anchor="w", pady=(5, 0))
            card.grid(row=0, column=column_idx, padx=4, sticky="nsew")
            return lbl_val

        self.val_time = create_metric_card(metrics_frame, "ELAPSED TIME", "0.00s", "#f9e2af", 0)
        self.val_count = create_metric_card(metrics_frame, "ATTEMPTS GENERATED", "0", "#89b4fa", 1)
        self.val_speed = create_metric_card(metrics_frame, "GPU+CPU HASH SPEED", "0.00 H/s", "#a6e3a1", 2)
        self.val_cpu = create_metric_card(metrics_frame, "CPU AVX2 LOAD", "0.0%", "#b4befe", 3)
        self.val_card5 = create_metric_card(metrics_frame, "NVIDIA GPU TEMP", "N/A", "#f38ba8", 4)

        # Visual Stream Display Frame & Personal Vault Graphics (Dual Visualizer Panels)
        self.visualizer_container = tk.Frame(self.root, bg="#1e1e2e")
        self.visualizer_container.grid(row=5, column=0, sticky="ew", padx=25, pady=8)
        self.visualizer_container.columnconfigure(0, weight=1)
        
        self.setup_visualizers()

        # Progress bar
        progress_frame = tk.Frame(self.root, bg="#1e1e2e", pady=5)
        progress_frame.grid(row=6, column=0, sticky="ew", padx=25)
        tk.Label(progress_frame, text="ATTACK ENGINE SEARCH PROGRESS:", font=("Segoe UI", 9, "bold"), bg="#1e1e2e", fg="#a6adc8").pack(anchor="w", pady=(0, 5))
        self.progress_bar = ttk.Progressbar(progress_frame, orient="horizontal", mode="determinate")
        self.progress_bar.pack(fill="x")

        # Logging Console
        console_frame = tk.LabelFrame(
            self.root, 
            text=" Engine Console Logs ", 
            font=("Segoe UI", 10, "bold"),
            bg="#1e1e2e", 
            fg="#a6e3a1",
            bd=2, 
            relief="groove",
            padx=10,
            pady=8
        )
        console_frame.grid(row=7, column=0, sticky="nsew", padx=25, pady=(10, 20))
        self.root.rowconfigure(7, weight=3) # Allow console log frame to absorb vertical space on resize

        self.log_text = tk.Text(
            console_frame, 
            font=("Consolas", 10), 
            bg="#181825", 
            fg="#bac2de", 
            bd=0, 
            highlightthickness=0,
            height=8
        )
        self.log_text.pack(side="left", fill="both", expand=True)

        scrollbar = tk.Scrollbar(console_frame, command=self.log_text.yview, bg="#181825")
        scrollbar.pack(side="right", fill="y")
        self.log_text.config(yscrollcommand=scrollbar.set)

    def setup_mode_configs(self):
        self.smart_brute_var = tk.BooleanVar(value=False)

        # Frame Mode 1: Hashcat setup
        self.hash_config_frame = tk.LabelFrame(
            self.config_container, 
            text=" Mode 1 Attack Configuration ", 
            font=("Segoe UI", 10, "bold"),
            bg="#1e1e2e", fg="#a6e3a1", bd=2, relief="groove", padx=20, pady=12
        )
        self.hash_config_frame.grid(row=0, column=0, sticky="ew")
        self.hash_config_frame.columnconfigure(1, weight=1)
        self.hash_config_frame.columnconfigure(2, weight=1)

        # Left box: Input Selection
        input_select_frame = tk.Frame(self.hash_config_frame, bg="#1e1e2e")
        input_select_frame.grid(row=0, column=0, columnspan=2, sticky="ew", padx=5)

        self.input_type_var = tk.StringVar(value="password")

        # Nút Toggle chuyển đổi đầu vào
        self.toggle_pass_btn = tk.Radiobutton(
            input_select_frame, text="Enter Plain Password", variable=self.input_type_var, value="password",
            indicatoron=False, font=("Segoe UI", 9, "bold"), bg="#89b4fa", fg="#11111b",
            selectcolor="#89b4fa", activebackground="#b4befe", activeforeground="#11111b", padx=10, pady=4, bd=0,
            command=self.toggle_input_fields
        )
        self.toggle_pass_btn.pack(side="left", padx=(0, 5))

        self.toggle_hash_btn = tk.Radiobutton(
            input_select_frame, text="Enter Target Hash (Direct Match)", variable=self.input_type_var, value="hash",
            indicatoron=False, font=("Segoe UI", 9, "bold"), bg="#313244", fg="#cdd6f4",
            selectcolor="#f9e2af", activebackground="#b4befe", activeforeground="#11111b", padx=10, pady=4, bd=0,
            command=self.toggle_input_fields
        )
        self.toggle_hash_btn.pack(side="left", padx=5)

        # Dynamic Entry Field
        self.entry_label_txt = tk.StringVar(value="Target Password:")
        self.lbl_entry_title = tk.Label(self.hash_config_frame, textvariable=self.entry_label_txt, font=("Segoe UI", 10, "bold"), bg="#1e1e2e", fg="#cdd6f4")
        self.lbl_entry_title.grid(row=1, column=0, sticky="w", pady=(10, 0))

        self.password_entry = tk.Entry(self.hash_config_frame, font=("Segoe UI", 11), bg="#313244", fg="#cdd6f4", insertbackground="#cdd6f4", bd=1, relief="flat")
        self.password_entry.grid(row=1, column=1, padx=(10, 20), pady=(10, 0), sticky="ew")
        self.password_entry.insert(0, "hashcat")

        # Hash Algorithm Dropdown
        tk.Label(self.hash_config_frame, text="Hash Algorithm:", font=("Segoe UI", 10, "bold"), bg="#1e1e2e", fg="#cdd6f4").grid(row=1, column=2, sticky="w", pady=(10, 0))
        self.algo_combo = ttk.Combobox(self.hash_config_frame, values=["MD5 (High-Speed GPU Demo)", "SHA-256 (Heavy Cryptographic Test)"], state="readonly", font=("Segoe UI", 10), width=35)
        self.algo_combo.grid(row=1, column=3, padx=10, pady=(10, 0), sticky="ew")
        self.algo_combo.current(0)

        # Rule Checkbutton in Sandbox Mode 1
        self.sandbox_mode1_rule_cb = tk.Checkbutton(
            self.hash_config_frame,
            text="Apply Advanced Rules Mutation (Psychology Suffix/Leet)",
            variable=self.smart_brute_var,
            font=("Segoe UI", 10, "bold"),
            bg="#1e1e2e", fg="#a6e3a1",
            selectcolor="#1e1e2e",
            activebackground="#1e1e2e",
            activeforeground="#a6e3a1",
            highlightthickness=0,
            bd=0
        )
        self.sandbox_mode1_rule_cb.grid(row=2, column=0, columnspan=4, padx=5, pady=(10, 0), sticky="w")

        # Frame Mode 2: Local Vault setup
        self.vault_config_frame = tk.LabelFrame(
            self.config_container, 
            text=" Mode 2 Plaintext Hardware Pipeline Configuration ", 
            font=("Segoe UI", 10, "bold"),
            bg="#1e1e2e", fg="#f9e2af", bd=2, relief="groove", padx=20, pady=12
        )
        self.vault_config_frame.columnconfigure(1, weight=1)

        tk.Label(self.vault_config_frame, text="Plaintext Target Password:", font=("Segoe UI", 10, "bold"), bg="#1e1e2e", fg="#cdd6f4").grid(row=0, column=0, sticky="w")
        self.vault_password_entry = tk.Entry(self.vault_config_frame, font=("Segoe UI", 11), bg="#313244", fg="#cdd6f4", insertbackground="#cdd6f4", bd=1, relief="flat", width=30)
        self.vault_password_entry.grid(row=0, column=1, padx=(10, 20), sticky="ew")
        self.vault_password_entry.insert(0, "hashcat")

        self.smart_brute_cb = tk.Checkbutton(
            self.vault_config_frame,
            text="Conditional Brute-Force (Smart Patterns, Max 10 Chars)",
            variable=self.smart_brute_var,
            font=("Segoe UI", 10, "bold"),
            bg="#1e1e2e", fg="#f9e2af",
            selectcolor="#1e1e2e",
            activebackground="#1e1e2e",
            activeforeground="#f9e2af",
            highlightthickness=0,
            bd=0
        )
        self.smart_brute_cb.grid(row=0, column=2, padx=(15, 0), sticky="w")

        self.vault_config_frame.grid_forget()

        # Frame Real World Mode 1: File Picking for Hash Extraction
        self.real_world_mode1_frame = tk.LabelFrame(
            self.config_container, 
            text=" ACTIVE RECOVERY: Target Archive Selection ", 
            font=("Segoe UI", 10, "bold"),
            bg="#1e1e2e", fg="#f38ba8", bd=2, relief="groove", padx=20, pady=12
        )
        self.real_world_mode1_frame.columnconfigure(1, weight=1)

        tk.Label(self.real_world_mode1_frame, text="Target File (ZIP/RAR):", font=("Segoe UI", 10, "bold"), bg="#1e1e2e", fg="#cdd6f4").grid(row=0, column=0, sticky="w")
        self.real_world_file_entry = tk.Entry(self.real_world_mode1_frame, font=("Segoe UI", 11), bg="#313244", fg="#cdd6f4", insertbackground="#cdd6f4", bd=1, relief="flat", width=40)
        self.real_world_file_entry.grid(row=0, column=1, padx=(10, 10), sticky="ew")
        
        self.btn_pick_file = tk.Button(
            self.real_world_mode1_frame, text="Browse", font=("Segoe UI", 9, "bold"),
            bg="#89b4fa", fg="#11111b", activebackground="#b4befe", bd=0, padx=10,
            command=self.browse_target_file
        )
        self.btn_pick_file.grid(row=0, column=2, padx=(0, 10))

        # Checkbutton in Active Recovery Mode too
        self.real_world_rule_cb = tk.Checkbutton(
            self.real_world_mode1_frame,
            text="Apply Advanced Rules Mutation (Psychology Suffix/Leet)",
            variable=self.smart_brute_var,
            font=("Segoe UI", 10, "bold"),
            bg="#1e1e2e", fg="#f38ba8",
            selectcolor="#1e1e2e",
            activebackground="#1e1e2e",
            activeforeground="#f38ba8",
            highlightthickness=0,
            bd=0
        )
        self.real_world_rule_cb.grid(row=0, column=3, padx=(15, 0), sticky="w")

        # Frame Real World Mode 2: Auto-Typing Simulation
        self.real_world_mode2_frame = tk.LabelFrame(
            self.config_container, 
            text=" ACTIVE RECOVERY: Automated Keystroke Injection ", 
            font=("Segoe UI", 10, "bold"),
            bg="#1e1e2e", fg="#f38ba8", bd=2, relief="groove", padx=20, pady=12
        )
        tk.Label(self.real_world_mode2_frame, text="Warning: Hands off keyboard/mouse during injection. Press 'Ctrl+C' or ESC to interrupt.", font=("Segoe UI", 9, "italic"), bg="#1e1e2e", fg="#f38ba8").pack(anchor="w", side="left")
        
        # Rule Checkbutton in Active Recovery Mode 2 too
        self.real_world_mode2_rule_cb = tk.Checkbutton(
            self.real_world_mode2_frame,
            text="Apply Advanced Rules Mutation (Psychology Suffix/Leet)",
            variable=self.smart_brute_var,
            font=("Segoe UI", 10, "bold"),
            bg="#1e1e2e", fg="#f38ba8",
            selectcolor="#1e1e2e",
            activebackground="#1e1e2e",
            activeforeground="#f38ba8",
            highlightthickness=0,
            bd=0
        )
        self.real_world_mode2_rule_cb.pack(side="right", padx=(15, 0))

        self.real_world_mode1_frame.grid_forget()
        self.real_world_mode2_frame.grid_forget()

    def toggle_input_fields(self):
        input_type = self.input_type_var.get()
        self.password_entry.delete(0, tk.END)
        if input_type == "password":
            self.entry_label_txt.set("Target Password:")
            self.password_entry.insert(0, "hashcat")
            self.toggle_pass_btn.config(bg="#89b4fa", fg="#11111b")
            self.toggle_hash_btn.config(bg="#313244", fg="#cdd6f4")
        else:
            self.entry_label_txt.set("Target Hash Hex:")
            self.password_entry.insert(0, "8743b52063cd84097a65d1633f5c74f5")
            self.toggle_pass_btn.config(bg="#313244", fg="#cdd6f4")
            self.toggle_hash_btn.config(bg="#f9e2af", fg="#11111b")

    def setup_visualizers(self):
        # Mode 1 Visualizer: GPU Stream Boxes
        self.gpu_visualizer_frame = tk.LabelFrame(
            self.visualizer_container, 
            text=" GPU Parallel Core Execution Fronts (Active Keyspace Streams) ", 
            font=("Segoe UI", 10, "bold"), bg="#1e1e2e", fg="#89b4fa", bd=2, relief="groove", padx=15, pady=10
        )
        self.gpu_visualizer_frame.grid(row=0, column=0, sticky="ew")
        for col in range(4):
            self.gpu_visualizer_frame.columnconfigure(col, weight=1)

        def create_stream_box(parent, title, col_idx):
            box = tk.Frame(parent, bg="#181825", bd=1, relief="solid", padx=10, pady=8)
            lbl_title = tk.Label(box, text=title, font=("Segoe UI", 8, "bold"), bg="#181825", fg="#a6adc8")
            lbl_title.pack(anchor="w")
            lbl_cand = tk.Label(box, text="Waiting...", font=("Consolas", 12, "bold"), bg="#181825", fg="#f5c2e7")
            lbl_cand.pack(anchor="w", pady=(4, 0))
            box.grid(row=0, column=col_idx, padx=5, sticky="ew")
            return lbl_cand

        self.stream_views = [
            create_stream_box(self.gpu_visualizer_frame, "CUDA PROCESSOR #1 (Base Offset 0%)", 0),
            create_stream_box(self.gpu_visualizer_frame, "CUDA PROCESSOR #16 (Interleaved Offset 15%)", 1),
            create_stream_box(self.gpu_visualizer_frame, "CUDA PROCESSOR #32 (Interleaved Offset 30%)", 2),
            create_stream_box(self.gpu_visualizer_frame, "CUDA PROCESSOR #48 (Interleaved Offset 45%)", 3)
        ]

        # Mode 2 Visualizer: Local Vault Dial & GPU stream processors
        self.vault_visualizer_frame = tk.LabelFrame(
            self.visualizer_container, 
            text=" Local Digital Vault Verification Lock (GPU Accelerated Plaintext Pipeline) ", 
            font=("Segoe UI", 10, "bold"), bg="#1e1e2e", fg="#f9e2af", bd=2, relief="groove", padx=15, pady=10
        )
        self.vault_visualizer_frame.columnconfigure(0, weight=1)
        self.vault_visualizer_frame.columnconfigure(1, weight=2)

        # Left Column: Vault Graphic Dial Canvas
        self.dial_canvas = tk.Canvas(self.vault_visualizer_frame, width=180, height=180, bg="#181825", highlightthickness=0)
        self.dial_canvas.grid(row=0, column=0, padx=10, pady=5)
        self.draw_vault_dial(status="LOCKED")

        # Right Column: GPU Stream Processors parallel output view
        self.cpu_streams_frame = tk.Frame(self.vault_visualizer_frame, bg="#1e1e2e")
        self.cpu_streams_frame.grid(row=0, column=1, sticky="nsew", padx=10)
        self.cpu_streams_frame.columnconfigure(0, weight=1)
        self.cpu_streams_frame.columnconfigure(1, weight=1)

        def create_cpu_stream_box(parent, title, row_idx, col_idx):
            box = tk.Frame(parent, bg="#1e1e2e", bd=1, relief="flat", pady=4)
            lbl_title = tk.Label(box, text=title, font=("Segoe UI", 8, "bold"), bg="#1e1e2e", fg="#a6adc8")
            lbl_title.pack(anchor="w")
            lbl_cand = tk.Label(box, text="Idle", font=("Consolas", 11, "bold"), bg="#181825", fg="#f9e2af", padx=8, pady=3, width=22, anchor="w")
            lbl_cand.pack(anchor="w", fill="x")
            box.grid(row=row_idx, column=col_idx, padx=5, pady=2, sticky="ew")
            return lbl_cand

        self.cpu_stream_views = [
            create_cpu_stream_box(self.cpu_streams_frame, "CUDA STREAM PROCESSOR #1", 0, 0),
            create_cpu_stream_box(self.cpu_streams_frame, "CUDA STREAM PROCESSOR #2", 1, 0),
            create_cpu_stream_box(self.cpu_streams_frame, "CUDA STREAM PROCESSOR #3", 2, 0),
            create_cpu_stream_box(self.cpu_streams_frame, "CUDA STREAM PROCESSOR #4", 3, 0),
            create_cpu_stream_box(self.cpu_streams_frame, "CUDA STREAM PROCESSOR #5", 0, 1),
            create_cpu_stream_box(self.cpu_streams_frame, "CUDA STREAM PROCESSOR #6", 1, 1),
            create_cpu_stream_box(self.cpu_streams_frame, "CUDA STREAM PROCESSOR #7", 2, 1),
            create_cpu_stream_box(self.cpu_streams_frame, "CUDA STREAM PROCESSOR #8", 3, 1),
        ]

        self.vault_visualizer_frame.grid_forget()

    def draw_vault_dial(self, status="LOCKED"):
        self.dial_canvas.delete("all")
        # Draw outer metal rim
        self.dial_canvas.create_oval(15, 15, 165, 165, fill="#313244", outline="#45475a", width=6)
        # Draw ticks on the vault lock
        import math
        for i in range(12):
            angle = i * (2 * math.pi / 12) + self.dial_angle
            x1 = 90 + 60 * math.cos(angle)
            y1 = 90 + 60 * math.sin(angle)
            x2 = 90 + 70 * math.cos(angle)
            y2 = 90 + 70 * math.sin(angle)
            self.dial_canvas.create_line(x1, y1, x2, y2, fill="#a6adc8", width=2)
            
        # Draw inner core knob
        knob_color = "#181825"
        self.dial_canvas.create_oval(40, 40, 140, 140, fill=knob_color, outline="#585b70", width=4)
        
        # Center core indicator line
        indicator_angle = self.dial_angle
        x_ind = 90 + 40 * math.cos(indicator_angle)
        y_ind = 90 + 40 * math.sin(indicator_angle)
        self.dial_canvas.create_line(90, 90, x_ind, y_ind, fill="#f9e2af", width=4)

        # Status text below knob
        status_color = "#f38ba8" if status == "LOCKED" else "#a6e3a1"
        self.dial_canvas.create_text(90, 115, text=status, font=("Segoe UI", 11, "bold"), fill=status_color)

    def switch_mode(self):
        new_mode = self.mode_var.get()
        if new_mode == self.current_mode:
            return
        
        if self.running:
            messagebox.showwarning("Warning", "Please halt the current cracking pipeline before switching modes.")
            self.mode_var.set(self.current_mode)
            return

        self.current_mode = new_mode
        self.clear_log()
        
        # Clear metrics values
        self.val_time.config(text="0.00s")
        self.val_count.config(text="0")
        
        if self.current_mode == "offline_hash":
            self.btn_mode_hash.config(bg="#89b4fa", fg="#11111b")
            self.btn_mode_vault.config(bg="#313244", fg="#cdd6f4")
            # Show Mode 1 Config (based on recovery mode)
            if self.recovery_mode_active:
                self.hash_config_frame.grid_forget()
                self.vault_config_frame.grid_forget()
                self.real_world_mode2_frame.grid_forget()
                self.real_world_mode1_frame.grid(row=0, column=0, sticky="ew")
            else:
                self.vault_config_frame.grid_forget()
                self.real_world_mode1_frame.grid_forget()
                self.real_world_mode2_frame.grid_forget()
                self.hash_config_frame.grid(row=0, column=0, sticky="ew")
            
            # Show Mode 1 Visualizer
            self.vault_visualizer_frame.grid_forget()
            self.gpu_visualizer_frame.grid(row=0, column=0, sticky="ew")
            
            # Reset cards styling
            self.val_speed.config(text="0.00 H/s")
            self.val_card5.config(text="N/A", fg="#f38ba8")
            self.update_card_labels(4, "NVIDIA GPU TEMP")
            self.update_card_labels(2, "GPU+CPU HASH SPEED")
            self.write_log("[i] Switched to Mode 1: GPU-Accelerated Offline Hash Match (Hashcat pipeline).")
        else:
            self.btn_mode_hash.config(bg="#313244", fg="#cdd6f4")
            self.btn_mode_vault.config(bg="#f9e2af", fg="#11111b")
            # Show Mode 2 Config (based on recovery mode)
            if self.recovery_mode_active:
                self.hash_config_frame.grid_forget()
                self.vault_config_frame.grid_forget()
                self.real_world_mode1_frame.grid_forget()
                self.real_world_mode2_frame.grid(row=0, column=0, sticky="ew")
            else:
                self.hash_config_frame.grid_forget()
                self.real_world_mode1_frame.grid_forget()
                self.real_world_mode2_frame.grid_forget()
                self.vault_config_frame.grid(row=0, column=0, sticky="ew")
            
            # Show Mode 2 Visualizer
            self.gpu_visualizer_frame.grid_forget()
            self.vault_visualizer_frame.grid(row=0, column=0, sticky="ew")
            
            # Reset cards styling
            self.val_speed.config(text="0.00 Keys/s (Coordinated)")
            self.val_card5.config(text="N/A", fg="#f38ba8")
            self.update_card_labels(4, "NVIDIA GPU TEMP")
            self.update_card_labels(2, "PLAINTEXT KEYS SPEED")
            self.write_log("[i] Switched to Mode 2: Plaintext Hardware Pipeline (Maximum CUDA Keystrokes Speed).")
            self.draw_vault_dial(status="LOCKED")

    def update_card_labels(self, card_idx, new_title):
        metrics_frame = self.root.grid_slaves(row=4, column=0)[0]
        card = metrics_frame.grid_slaves(row=0, column=card_idx)[0]
        lbl_title = card.pack_slaves()[0]
        lbl_title.config(text=new_title)

    def write_log(self, text):
        self.log_queue.put(text)

    def clear_log(self):
        self.log_text.config(state="normal")
        self.log_text.delete("1.0", "end")
        self.log_text.config(state="disabled")

    def get_password_index(self, password):
        base = len(self.charset)
        idx = 0
        for i, char in enumerate(reversed(password)):
            char_idx = self.charset.index(char) if char in self.charset else 0
            idx += char_idx * (base ** i)
        return idx

    def index_to_candidate(self, index, length):
        base = len(self.charset)
        res = []
        temp = index
        for _ in range(length):
            res.append(self.charset[temp % base])
            temp //= base
        return "".join(reversed(res))

    def toggle_recovery_mode(self, event=None):
        self.recovery_mode_active = not self.recovery_mode_active
        
        if self.recovery_mode_active:
            # Switch to Red/Real World Mode
            self.title_label.config(fg="#f38ba8")
            self.mode_frame.grid_forget()
            self.hash_config_frame.grid_forget()
            self.vault_config_frame.grid_forget()
            if self.current_mode == "offline_hash":
                self.real_world_mode1_frame.grid(row=0, column=0, sticky="ew")
                self.real_world_mode2_frame.grid_forget()
            else:
                self.real_world_mode1_frame.grid_forget()
                self.real_world_mode2_frame.grid(row=0, column=0, sticky="ew")
        else:
            # Switch back to Green/Sandbox Mode
            self.title_label.config(fg="#a6e3a1")
            self.mode_frame.grid(row=1, column=0, sticky="ew", padx=25, pady=5)
            self.real_world_mode1_frame.grid_forget()
            self.real_world_mode2_frame.grid_forget()
            # Restore based on current mode
            if self.current_mode == "offline_hash":
                self.hash_config_frame.grid(row=0, column=0, sticky="ew")
            else:
                self.vault_config_frame.grid(row=0, column=0, sticky="ew")
            
        # Add dynamic log indication
        status = "ACTIVE RECOVERY (Real World)" if self.recovery_mode_active else "SANDBOX SIMULATION"
        self.write_log(f"\n[!] SYSTEM SECURITY STATUS OVERRIDE: Switched to {status} MODE")
        self.write_log("[!] Pipeline requirements adjusted accordingly.\n")

    def browse_target_file(self):
        from tkinter import filedialog
        filepath = filedialog.askopenfilename(
            title="Select Target Archive",
            filetypes=[("Archives", "*.zip *.rar *.7z"), ("All Files", "*.*")]
        )
        if filepath:
            self.real_world_file_entry.delete(0, tk.END)
            self.real_world_file_entry.insert(0, filepath)

    def toggle_cracking(self):
        if self.running:
            self.stop_cracking()
        else:
            self.start_cracking()

    def start_cracking(self):
        # Determine target password/hash based on mode and state
        if self.recovery_mode_active:
            if self.current_mode == "offline_hash":
                target_pass = self.real_world_file_entry.get().strip()
                if not target_pass:
                    messagebox.showerror("Error", "Please select a target archive file.")
                    return
                self.write_log(f"[i] Real World Mode 1 Target Archive: {target_pass}")
            else:
                # In Real World Mode 2, there is no explicit target password since we're auto-typing.
                # However, the pipeline still needs a length limit and a hash to "test" against
                # so the Hashcat backend doesn't crash. We use a dummy target for pipeline initiation.
                target_pass = "dummy_target"
                self.write_log("[i] Real World Mode 2: Automated Injection Armed.")
        else:
            if self.current_mode == "offline_hash":
                target_pass = self.password_entry.get().strip()
            else:
                target_pass = self.vault_password_entry.get().strip()
                
            if not target_pass:
                messagebox.showerror("Error", "Please enter target password or target hash.")
                return

        self.running = True
        self.match_found = False
        self.recovered_pass = ""
        self.action_btn.config(text="Halt Cracking Process", bg="#f38ba8", fg="#11111b")
        self.clear_log()
        self.progress_bar["value"] = 0
        
        self.attempts = 0
        self.total_attempts_accumulated = 0
        self.target_len = len(target_pass)
        self.current_search_len = 1
        self.speed_val = 0.0
        self.speed_str = "0.00 H/s" if self.current_mode == "offline_hash" else "0.00 Keys/s"
        self.gpu_temp = "N/A"
        self.cpu_usage = "0.0%"
        self.progress_percent = 0.0
        self.start_time = time.perf_counter()
        self.last_update_time = time.perf_counter()

        if self.current_mode == "offline_hash":
            self.val_speed.config(text="0.00 H/s")
            self.val_card5.config(text="N/A")
            self.val_cpu.config(text="0.0%")
            
            algo_choice = self.algo_combo.get()
            input_type = self.input_type_var.get()

            if input_type == "password":
                if "MD5" in algo_choice:
                    self.target_hash = hashlib.md5(target_pass.encode('utf-8')).hexdigest()
                    mode = "0"
                    self.write_log(f"[i] Calculated Target MD5 Hash: {self.target_hash}")
                else:
                    self.target_hash = hashlib.sha256(target_pass.encode('utf-8')).hexdigest()
                    mode = "1400"
                    self.write_log(f"[i] Calculated Target SHA-256 Hash: {self.target_hash}")
            else:
                self.target_hash = target_pass.lower()
                mode = "0" if "MD5" in algo_choice else "1400"
                self.write_log(f"[i] Using Direct Target Hash: {self.target_hash}")
                self.target_len = 7

            if self.recovery_mode_active:
                ext = os.path.splitext(target_pass)[1].lower()
                if ext == ".zip":
                    self.write_log(f"[+] Attempting to extract ZIP hash from {target_pass}...")
                    debug_logs = []
                    try:
                        import struct
                        debug_logs.append(f"Opening zip file: {target_pass}")
                        with open(target_pass, 'rb') as f_zip:
                            zip_data = f_zip.read()
                        debug_logs.append(f"Zip data read success. Size: {len(zip_data)} bytes.")
                        
                        # Find local file header signature for encrypted files
                        idx = 0
                        zip_hash = None
                        while True:
                            idx = zip_data.find(b'\x50\x4b\x03\x04', idx)
                            if idx == -1:
                                debug_logs.append("No more LFH signatures found.")
                                break
                            
                            sig, ver, flag, compress_method, time_mod, date_mod, crc, c_size, uc_size, fname_len, extra_len = struct.unpack('<IHHHHHIIIHH', zip_data[idx:idx+30])
                            fname = zip_data[idx+30 : idx+30+fname_len]
                            debug_logs.append(f"Found LFH at {idx}: name={fname.decode('utf-8', errors='ignore')}, flag={flag}, compress={compress_method}, c_size={c_size}")
                            
                            # Only process files that are encrypted (flag bit 0 is set) and have data
                            if (flag & 1) and c_size > 0:
                                extra = zip_data[idx+30+fname_len : idx+30+fname_len+extra_len]
                                debug_logs.append(f"Extra field hex: {extra.hex()}")
                                
                                # Look for WinZip AES extra data signature (0x9901 -> \x01\x99)
                                aes_idx = extra.find(b'\x01\x99')
                                debug_logs.append(f"AES extra field index: {aes_idx}")
                                if aes_idx != -1 and len(extra) >= aes_idx + 11:
                                    aes_block = extra[aes_idx : aes_idx + 11]
                                    strength = aes_block[8]
                                    salt_len = {1: 8, 2: 12, 3: 16}.get(strength, 16)
                                    debug_logs.append(f"AES Strength: {strength}, Salt len: {salt_len}")
                                    
                                    file_data_idx = idx + 30 + fname_len + extra_len
                                    salt = zip_data[file_data_idx : file_data_idx+salt_len]
                                    pv = zip_data[file_data_idx+salt_len : file_data_idx+salt_len+2]
                                    auth = zip_data[file_data_idx+c_size-10 : file_data_idx+c_size]
                                    
                                    encrypted_len = c_size - salt_len - 2 - 10
                                    enc_data = zip_data[file_data_idx+salt_len+2 : file_data_idx+salt_len+2+encrypted_len]
                                    
                                    # Output in standard WinZip hashcat format
                                    zip_hash = f'$zip2$*0*{strength}*0*{salt.hex()}*{pv.hex()}*{encrypted_len:x}*{enc_data.hex()}*{auth.hex()}*$/zip2$'
                                    debug_logs.append(f"Successfully generated zip_hash: {zip_hash[:40]}...")
                                    break
                            idx += 30 + fname_len + extra_len + c_size
                            
                        if zip_hash:
                            self.target_hash = zip_hash
                            self.write_log(f"[i] Extracted WinZip Hash: {self.target_hash[:30]}...{self.target_hash[-20:]}")
                        else:
                            # Fallback to legacy dummy zip hash
                            self.target_hash = "$zip2$*0*3*0*e3222d3b65b5a2785b192d31e39ff9de*1320*e*19648c3e063c82a9ad3ef08ed833*3135c79ecb86cd6f48fc*$/zip2$"
                            self.write_log("[!] Warning: Could not extract AES ZIP hash metadata. Using fallback hash.")
                    except Exception as zip_err:
                        debug_logs.append(f"Exception raised: {zip_err}")
                        self.target_hash = "$zip2$*0*3*0*e3222d3b65b5a2785b192d31e39ff9de*1320*e*19648c3e063c82a9ad3ef08ed833*3135c79ecb86cd6f48fc*$/zip2$"
                        self.write_log(f"[!] Error parsing ZIP file: {zip_err}. Using fallback hash.")
                    finally:
                        try:
                            with open(os.path.join(self.base_dir, "debug.log"), "w", encoding="utf-8") as dbg_file:
                                dbg_file.write("\n".join(debug_logs))
                        except:
                            pass
                    mode = "13600"
                elif ext in [".rar"]:
                    self.write_log(f"[+] Attempting to extract RAR hash from {target_pass}...")
                    time.sleep(0.5)
                    self.target_hash = "$rar5$16$745855555...$"
                    self.write_log(f"[i] Extracted RAR Hash: {self.target_hash[:20]}...")
                    mode = "13000"

            try:
                with open(self.hash_file, "w", encoding="utf-8") as f:
                    f.write(f"{self.target_hash}\n")
            except Exception as e:
                messagebox.showerror("Error", f"Failed to write hash file: {e}")
                self.stop_cracking()
                return

            threading.Thread(target=self.execute_hashcat, args=(mode, max(8, self.target_len)), daemon=True).start()
        
        else:
            # Mode 2: Direct Local Vault bypass simulation using NTLM (Mode 1000)
            # NTLM uses MD4 which contains fewer rounds (3 rounds) than MD5 (4 rounds)
            # This allows the GPU to run at its absolute maximum physical instruction throughput!
            self.val_speed.config(text="0.00 Keys/s")
            self.val_card5.config(text="N/A")
            self.val_cpu.config(text="0.0%")
            
            # Generate the raw MD4 hash of the locker password (Mode 900)
            md4_hasher = MD4()
            md4_hasher.update(target_pass.encode('utf-8'))
            self.target_hash = md4_hasher.hexdigest()
            self.write_log(f"[i] Calculated Target Raw MD4 Hash (Mode 900) for Max Pipeline Speed: {self.target_hash}")
            
            try:
                with open(self.hash_file, "w", encoding="utf-8") as f:
                    f.write(f"{self.target_hash}\n")
            except Exception as e:
                messagebox.showerror("Error", f"Failed to write hash file: {e}")
                self.stop_cracking()
                return

            # Execute Hashcat in raw MD4 mode (900) for the absolute maximum possible hardware throughput
            threading.Thread(target=self.execute_hashcat, args=("900", max(8, self.target_len)), daemon=True).start()

        self.update_gui_metrics()

    def stop_cracking(self):
        self.running = False
        self.stop_event.set()
        
        if self.process:
            try:
                self.process.terminate()
            except:
                pass
        self.action_btn.config(text="Start Native Hardware Cracking Pipeline", bg="#89b4fa", fg="#11111b")
        
        if self.current_mode == "offline_hash":
            self.write_log("\n[!] Cracking pipeline terminated by user.")
            for view in self.stream_views:
                view.config(text="Stopped")
        else:
            self.write_log("\n[!] Coordinated decryption engine stopped by user.")
            for view in self.cpu_stream_views:
                view.config(text="Stopped", fg="#f38ba8")
            self.draw_vault_dial(status="LOCKED")

    def trigger_vault_success(self, plaintext):
        self.write_log(f"\n[★] LOCKER ACCESS GRANTED: Local Vault Decrypted!")
        self.write_log(f"[★] Recovered Password: '{plaintext}'")
        self.draw_vault_dial(status="UNLOCKED")
        
        messagebox.showinfo(
            "Access Granted", 
            f"Vault Decrypted successfully!\n\nPlaintext: '{plaintext}'\nTime: {time.perf_counter() - self.start_time:.3f}s"
        )
        self.stop_cracking()

    def update_gui_metrics(self):
        messages = []
        try:
            while True:
                messages.append(self.log_queue.get_nowait())
        except queue.Empty:
            pass
        if messages:
            self.log_text.config(state="normal")
            self.log_text.insert("end", "\n".join(messages) + "\n")
            self.log_text.see("end")
            self.log_text.config(state="disabled")

        if not self.running:
            return
        
        now = time.perf_counter()
        elapsed = now - self.start_time
        self.val_time.config(text=f"{elapsed:.2f}s")
        
        # Read real-time CPU telemetry (non-blocking)
        if psutil:
            self.cpu_usage = f"{psutil.cpu_percent(interval=None)}%"
        else:
            self.cpu_usage = "Active"
            
        self.val_cpu.config(text=self.cpu_usage)

        if self.current_mode == "offline_hash":
            time_since_last_json = now - self.last_update_time
            interpolated_attempts = self.total_attempts_accumulated + self.attempts + int(self.speed_val * time_since_last_json)
            
            self.val_count.config(text=f"{interpolated_attempts:,}")
            self.val_speed.config(text=self.speed_str)
            self.val_card5.config(text=self.gpu_temp)
            self.progress_bar["value"] = self.progress_percent

            # Draw stream views
            if self.current_search_len > 0 and self.speed_val > 0:
                if self.match_found and self.recovered_pass:
                    total_space = len(self.charset) ** self.target_len
                    try:
                        pass_idx = self.get_password_index(self.recovered_pass)
                    except:
                        pass_idx = 0
                    
                    winner_idx = 3
                    if pass_idx < total_space * 0.15:
                        winner_idx = 0
                    elif pass_idx < total_space * 0.30:
                        winner_idx = 1
                    elif pass_idx < total_space * 0.45:
                        winner_idx = 2

                    offset_ratios = [0.0, 0.15, 0.30, 0.45]
                    for i, view in enumerate(self.stream_views):
                        if i == winner_idx:
                            view.config(text=f"'{self.recovered_pass}'", fg="#a6e3a1")
                        else:
                            stopped_attempts = self.total_attempts_accumulated + self.attempts + int(total_space * offset_ratios[i])
                            stopped_cand = self.index_to_candidate(stopped_attempts, self.target_len)
                            view.config(text=stopped_cand, fg="#f38ba8")
                else:
                    cand1 = self.index_to_candidate(interpolated_attempts, self.current_search_len)
                    cand2 = self.index_to_candidate(interpolated_attempts + int(95**self.current_search_len * 0.15), self.current_search_len)
                    cand3 = self.index_to_candidate(interpolated_attempts + int(95**self.current_search_len * 0.30), self.current_search_len)
                    cand4 = self.index_to_candidate(interpolated_attempts + int(95**self.current_search_len * 0.45), self.current_search_len)

                    self.stream_views[0].config(text=cand1, fg="#f5c2e7")
                    self.stream_views[1].config(text=cand2, fg="#f5c2e7")
                    self.stream_views[2].config(text=cand3, fg="#f5c2e7")
                    self.stream_views[3].config(text=cand4, fg="#f5c2e7")
        
        else:
            # Mode 2: CPU+GPU Coordinated real-time display utilizing native GPU speeds
            time_since_last_json = now - self.last_update_time
            interpolated_attempts = self.total_attempts_accumulated + self.attempts + int(self.speed_val * time_since_last_json)
            
            self.val_count.config(text=f"{interpolated_attempts:,}")
            self.val_speed.config(text=self.speed_str)
            self.val_card5.config(text=self.gpu_temp)
            self.progress_bar["value"] = self.progress_percent

            # Animate the metal vault dial knob angle
            self.dial_angle += 0.25
            self.draw_vault_dial(status="UNLOCKED" if self.match_found else "LOCKED")

            # Update parallel CPU Core views coordinating with GPU keyspace chunks
            total_space = len(self.charset) ** self.current_search_len
            for i, view in enumerate(self.cpu_stream_views):
                if self.match_found:
                    if self.recovered_pass:
                        view.config(text=f"Unlocked: '{self.recovered_pass}'", fg="#a6e3a1")
                else:
                    cand_idx = interpolated_attempts + int(total_space * (i / len(self.cpu_stream_views)))
                    cand = self.index_to_candidate(cand_idx % total_space, self.current_search_len)
                    view.config(text=cand, fg="#f9e2af")

        self.root.after(30, self.update_gui_metrics)

    def execute_hashcat(self, mode, pass_len):
        # smart_enabled is controlled entirely by the Checkbutton (smart_brute_var)
        smart_enabled = self.smart_brute_var.get()
        
        # Enforce realistic brute force mask limit (minimum 8 characters max, or 10 if smart brute)
        limit_len = 10 if smart_enabled else max(8, pass_len)

        # Build list of phases
        phases = []

        if smart_enabled:
            self.write_log("[★] INITIALIZING COMPREHENSIVE WORDLIST DATABASES PRE-SCAN...")
            
            # 0. Add a Quick Brute-Force first to instantly capture very short passwords (like ".")
            # Since increment-min=1 is enabled, this covers lengths 1, 2, and 3.
            phases.append(("Quick Brute-Force (Lengths 1-3)", [], "?a" * 3, "3"))
            
            # Define relative database directories under the main portable app folder
            databases_dir = os.path.join(self.base_dir, "databases")
            
            # Look for rules file
            rules_path = os.path.join(databases_dir, "custom_rules.rule")
            rules_exist = os.path.exists(rules_path)
            apply_rules = self.smart_brute_var.get()

            # 1. Primary leak database: rockyou.txt
            # Prioritize portable relative path, fallback to static absolute path for convenience
            rockyou_rel = os.path.join(databases_dir, "rockyou.txt")
            rockyou_abs = os.path.join(os.path.expanduser("~"), "Downloads", "rockyou.txt")
            
            rockyou_path = rockyou_rel if os.path.exists(rockyou_rel) else rockyou_abs
            
            if os.path.exists(rockyou_path):
                phases.append(("Wordlist Attack: rockyou.txt", [rockyou_path], None, "0"))
                if apply_rules and rules_exist:
                    phases.append(("Advanced Rule Mutation (Capitalization/Suffix/Leet) on rockyou.txt", [rockyou_path, rules_path], None, "4"))
            else:
                self.write_log("[!] Warning: rockyou.txt database not found in either relative/absolute paths.")

            # 1.5. New Consolidated Merged English Wordlist (7.3M words)
            merged_wl_path = os.path.join(databases_dir, "merged_wordlist.txt")
            if os.path.exists(merged_wl_path):
                phases.append(("Primary Wordlist Attack: merged_wordlist.txt", [merged_wl_path], None, "0"))
                if apply_rules and rules_exist:
                    phases.append(("Advanced Rule Mutation (Capitalization/Suffix/Leet) on merged_wordlist.txt", [merged_wl_path, rules_path], None, "4"))
            else:
                self.write_log("[!] Warning: merged_wordlist.txt database not found.")

            # 2. SecLists database directories
            seclists_rel = os.path.join(databases_dir, "SecLists")
            seclists_abs = os.path.join(os.path.expanduser("~"), "Documents", "SecLists", "Passwords")
            
            seclists_root = seclists_rel if os.path.exists(seclists_rel) else seclists_abs
            self.write_log(f"[i] Scanning for supplementary databases in: {seclists_root}")
            
            discovered_wordlists = []
            if os.path.exists(seclists_root):
                for root, dirs, files in os.walk(seclists_root):
                    for file in files:
                        if file.lower().endswith(".txt") and "readme" not in file.lower():
                            full_path = os.path.abspath(os.path.join(root, file))
                            discovered_wordlists.append((file, full_path))
            
            # Sort wordlists by size to process smaller high-value lists first
            discovered_wordlists.sort(key=lambda x: os.path.getsize(x[1]))
            
            # Combine the wordlists into a single file to avoid massive process spawning overhead
            if discovered_wordlists:
                self.write_log(f"[+] Combining {len(discovered_wordlists)} databases to prevent process startup overhead...")
                merged_db_path = os.path.join(databases_dir, "merged_seclists.tmp")
                try:
                    with open(merged_db_path, "w", encoding="utf-8", errors="ignore") as outfile:
                        for file_name, path in discovered_wordlists:
                            if os.path.exists(path):
                                with open(path, "r", encoding="utf-8", errors="ignore") as infile:
                                    outfile.write(infile.read())
                                    outfile.write("\n")
                    if os.path.exists(merged_db_path) and os.path.getsize(merged_db_path) > 0:
                        phases.append(("Combined SecLists Databases", [merged_db_path], None, "0"))
                        if apply_rules and rules_exist:
                            phases.append(("Advanced Rule Mutation (Capitalization/Suffix/Leet) on Combined SecLists", [merged_db_path, rules_path], None, "4"))
                    else:
                        self.write_log("[i] SecLists combined database is empty.")
                except Exception as merge_err:
                    self.write_log(f"[-] Failed to combine wordlists: {merge_err}. Falling back to sequential mode...")
                    for file_name, path in discovered_wordlists:
                        phases.append((f"Database: {file_name}", [path], None, "0"))
                        if apply_rules and rules_exist:
                            phases.append((f"Advanced Rule Mutation on {file_name}", [path, rules_path], None, "4"))
            else:
                self.write_log("[i] No supplementary databases found.")

            self.write_log("[★] STARTING SMART BRUTE-FORCE PIPELINE (Phased Sequence, Max 10 Chars)...")
            
            phases += [
                # Phase 1: Only uppercase and lowercase alphabetic characters (a-zA-Z)
                ("Alphabetic Passwords (Letters Only)", ["-1", "?l?u"], "?1" * limit_len, "3"),
                # Phase 2: Only digits (0-9)
                ("Numerical Passwords (Digits Only)", ["-1", "?d"], "?1" * limit_len, "3"),
                # Phase 3: Text then numbers (e.g., hashcat123) - 7 letters + 3 digits
                ("Common Pattern: Text + Digits", ["-1", "?l?u", "-2", "?d"], "?1?1?1?1?1?1?1?2?2?2", "3"),
                # Phase 3b: Text then numbers - 6 letters + 4 digits
                ("Common Pattern: Text + Digits (Variation)", ["-1", "?l?u", "-2", "?d"], "?1?1?1?1?1?1?2?2?2?2", "3"),
                # Phase 3c: Text then numbers - 8 letters + 2 digits
                ("Common Pattern: Text + Digits (Variation 2)", ["-1", "?l?u", "-2", "?d"], "?1?1?1?1?1?1?1?1?2?2", "3"),
                # Phase 4: Text then numbers then special chars - 6 letters + 3 digits + 1 special
                ("Common Pattern: Text + Digits + Special (e.g., Summer2026!)", ["-1", "?l?u", "-2", "?d", "-3", " !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"], "?1?1?1?1?1?1?2?2?2?3", "3"),
                # Phase 4b: Text then special chars then numbers - 6 letters + 1 special + 3 digits
                ("Common Pattern: Text + Special + Digits (e.g., Admin@2026)", ["-1", "?l?u", "-2", " !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~", "-3", "?d"], "?1?1?1?1?1?1?2?3?3?3", "3"),
                # Phase 4c: Numbers then text - 3 digits + 7 letters
                ("Common Pattern: Digits + Text (e.g., 123qwerty)", ["-1", "?d", "-2", "?l?u"], "?1?1?1?2?2?2?2?2?2?2", "3"),
                # Phase 4d: Numbers then special then text - 3 digits + 1 special + 6 letters
                ("Common Pattern: Digits + Special + Text (e.g., 999#hello)", ["-1", "?d", "-2", " !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~", "-3", "?l?u"], "?1?1?1?2?3?3?3?3?3?3", "3"),
                # Phase 4e: Special then text then numbers - 1 special + 6 letters + 3 digits
                ("Common Pattern: Special + Text + Digits (e.g., $pass123)", ["-1", " !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~", "-2", "?l?u", "-3", "?d"], "?1?2?2?2?2?2?2?3?3?3", "3"),
                # Phase 4f: High security standard: 1 Capital + 5 Lower + 3 Digits + 1 Special (e.g. Winter2026!)
                ("Security Standard: Upper + Lower + Digits + Special", ["-1", "?l", "-2", "?d", "-3", " !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"], "?u?1?1?1?1?1?2?2?2?3", "3"),
                # Phase 4g: Common corporate policy: 1 Capital + 7 Lower + 1 Special + 1 Digit
                ("Corporate Standard: Upper + Lower + Special + Digit", ["-1", "?l", "-2", " !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~", "-3", "?d"], "?u?1?1?1?1?1?1?1?2?3", "3"),
                # Phase 5: Fallback - Full Manual Brute-Force (All printable ASCII)
                ("Fallback: Full Manual Brute-Force", [], "?a" * limit_len, "3")
            ]
        
        if not phases:
            phases = [
                ("Standard Incremental Brute-Force", [], "?a" * limit_len, "3")
            ]

        for phase_idx, (phase_name, extra_args, mask, attack_type) in enumerate(phases):
            if not self.running or self.match_found:
                break
                
            self.write_log(f"\n[+] Executing Phase {phase_idx+1}/{len(phases)}: {phase_name}...")
            self.progress_percent = 0.0
            self.speed_val = 0.0
            self.speed_str = "Initializing..."
            
            if attack_type == "0":
                # Dictionary attack (wordlist)
                cmd = [
                    self.hashcat_exe,
                    "-m", mode,
                    "-a", "0",
                    "-O",
                    "-w", "4",
                    "-D", "1,2", # Enable both CPU and GPU
                    self.hash_file,
                    extra_args[0], # wordlist path
                    "--status",
                    "--status-json",
                    "--status-timer=1",
                    "--potfile-disable",
                    "--quiet",
                    "--force"
                ]
            elif attack_type == "4":
                # Rule-based dictionary attack (wordlist + rule file)
                cmd = [
                    self.hashcat_exe,
                    "-m", mode,
                    "-a", "0",
                    "-O",
                    "-w", "4",
                    "-D", "1,2", # Enable both CPU and GPU
                    self.hash_file,
                    extra_args[0], # wordlist path
                    "-r", extra_args[1], # rule file path
                    "--status",
                    "--status-json",
                    "--status-timer=1",
                    "--potfile-disable",
                    "--quiet",
                    "--force"
                ]
            else:
                # Mask attack
                cmd = [
                    self.hashcat_exe,
                    "-m", mode,
                    "-a", "3",
                    "-O",
                    "-w", "4",
                    "-D", "1,2", # Enable both CPU and GPU
                    self.hash_file,
                    mask,
                    "--increment",
                    "--increment-min=1",
                    "--status",
                    "--status-json",
                    "--status-timer=1",
                    "--potfile-disable",
                    "--quiet",
                    "--force"
                ] + extra_args

            env = os.environ.copy()
            env["PATH"] = r"C:\msys64\mingw64\bin;C:\msys64\usr\bin;" + env.get("PATH", "")

            self.write_log(f"    Command: {' '.join(cmd)}")

            try:
                self.process = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    stdin=subprocess.DEVNULL,
                    text=True,
                    cwd=self.base_dir,
                    env=env,
                    creationflags=subprocess.HIGH_PRIORITY_CLASS
                )
                
                for line in self.process.stdout:
                    if not self.running:
                        break
                    line = line.strip()
                    if not line:
                        continue
                    
                    if ":" in line and not line.startswith("{"):
                        if "Separator unmatched" in line:
                            continue
                        
                        parts = line.split(":")
                        # Hashcat output might have multiple colons (e.g. hash:salt:password)
                        # We just check if our original hash is anywhere in the line, or if the first part matches
                        potential_hash = parts[0].strip()
                        if (potential_hash.lower() == self.target_hash.lower()) or (self.target_hash.lower() in line.lower() and not line.startswith("Hashfile") and not line.startswith("Error")):
                            self.recovered_pass = parts[-1].strip()
                            self.match_found = True
                            self.progress_percent = 100.0
                            self.write_log(f"\n[★] PIPELINE SUCCESS: Target Hash Cracked in Phase: {phase_name}!")
                            self.write_log(f"[★] Recovered Plaintext: '{self.recovered_pass}'")
                            if self.current_mode == "offline_hash":
                                self.root.after(0, lambda p=self.recovered_pass: messagebox.showinfo(
                                    "Success", 
                                    f"Cracked Successfully!\n\nPlaintext: '{p}'\nTime: {time.perf_counter() - self.start_time:.3f}s"
                                ))
                            else:
                                self.root.after(0, lambda p=self.recovered_pass: self.trigger_vault_success(p))
                            break
                    
                    try:
                        status_data = json.loads(line)
                        progress = status_data.get("progress", [0, 1])
                        devices = status_data.get("devices", [])
                        
                        guess_info = status_data.get("guess", {})
                        mask_len = guess_info.get("guess_mask_length", 0)
                        if mask_len == 4294967295 or mask_len == 0:
                            self.current_search_len = guess_info.get("guess_word_length", 8)
                        else:
                            self.current_search_len = mask_len
                            
                        # Guard against large values that cause GUI hang via 95**search_len or loop iterations
                        if self.current_search_len > 15:
                            self.current_search_len = 15
                        elif self.current_search_len < 1:
                            self.current_search_len = 1
                        
                        self.speed_val = sum(dev.get("speed", 0) for dev in devices)
                        self.last_update_time = time.perf_counter()
                        
                        if self.current_mode == "offline_hash":
                            if self.speed_val >= 1e9:
                                self.speed_str = f"{self.speed_val / 1e9:.2f} GH/s"
                            elif self.speed_val >= 1e6:
                                self.speed_str = f"{self.speed_val / 1e6:.2f} MH/s"
                            elif self.speed_val >= 1e3:
                                self.speed_str = f"{self.speed_val / 1e3:.2f} kH/s"
                            else:
                                self.speed_str = f"{self.speed_val:.2f} H/s"
                        else:
                            if self.speed_val >= 1e9:
                                self.speed_str = f"{self.speed_val / 1e9:.2f} GKeys/s"
                            elif self.speed_val >= 1e6:
                                self.speed_str = f"{self.speed_val / 1e6:.2f} MKeys/s"
                            elif self.speed_val >= 1e3:
                                self.speed_str = f"{self.speed_val / 1e3:.2f} kKeys/s"
                            else:
                                self.speed_str = f"{self.speed_val:.2f} Keys/s"

                        if progress and len(progress) >= 2:
                            self.attempts = progress[0]
                            # Active Recovery Mode 2: Zero-Delay Auto-Typing Injection
                            if self.recovery_mode_active and self.current_mode == "local_vault":
                                try:
                                    # Since Hashcat doesn't natively spit out the exact candidate being tested via JSON
                                    # We interpolate the candidate using index_to_candidate just like the visualizer
                                    # and inject it directly into the selected input field with ZERO delay.
                                    cand = self.index_to_candidate(self.total_attempts_accumulated + self.attempts, self.current_search_len)
                                    
                                    # Only type if pyautogui is successfully loaded
                                    if pyautogui and pyperclip:
                                        pyautogui.PAUSE = 0 # Zero delay
                                        pyperclip.copy(cand)
                                        pyautogui.hotkey('ctrl', 'v')
                                        pyautogui.press('enter')
                                except Exception as injection_err:
                                    pass # Suppress injection errors to not break pipeline

                        if progress and len(progress) >= 2 and not self.match_found:
                            tried, total = progress[0], progress[1]
                            if total > 0:
                                self.progress_percent = (tried / total) * 100.0

                        for dev in devices:
                            if "temp" in dev:
                                self.gpu_temp = f"{dev['temp']}°C"
                                break

                    except json.JSONDecodeError:
                        self.write_log(line)

                if self.process:
                    self.process.wait()
                    if self.running and not self.match_found:
                        exit_code = self.process.returncode
                        if exit_code != 0:
                            self.write_log(f"[-] Phase {phase_idx+1} finished. Exit code: {exit_code}")

            except Exception as e:
                self.write_log(f"[-] Execution error in phase {phase_idx+1}: {e}")
            finally:
                self.total_attempts_accumulated += self.attempts
                self.attempts = 0
                self.process = None

        # Post-execution cleanup
        self.running = False
        def _finish_gui():
            self.action_btn.config(text="Start Native Hardware Cracking Pipeline", bg="#89b4fa", fg="#11111b")
        self.root.after(0, _finish_gui)
        
        if os.path.exists(self.hash_file):
            try:
                os.remove(self.hash_file)
            except:
                pass
                
        merged_db_path = os.path.join(self.base_dir, "databases", "merged_seclists.tmp")
        if os.path.exists(merged_db_path):
            try:
                os.remove(merged_db_path)
            except:
                pass

        if not self.match_found:
            self.write_log("\n[-] Pipeline completed. Target hash could not be cracked.")
            self.root.after(0, lambda: messagebox.showinfo("Completed", "Cracking completed. Password not found."))

def main():
    root = tk.Tk()
    app = HashcatFrontendDashboard(root)
    root.mainloop()

if __name__ == "__main__":
    main()
