import os
import re
import time

def main():
    target_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "databases")
    output_filename = "merged_wordlist.txt"
    output_filepath = os.path.join(target_dir, output_filename)
    
    print("=" * 60)
    print("STARTING DEDUPLICATION & MERGING PIPELINE")
    print("=" * 60)
    
    start_time = time.time()
    unique_words = set()
    
    # Regex to filter for valid English/Latin vocabulary:
    # Allows letters (including common accented Latin chars like é, à, ö), digits, hyphens, apostrophes, dots, and spaces.
    # Must contain at least one letter.
    valid_word_pat = re.compile(r"^[a-zA-Z0-9\u00C0-\u00FF\'\-\.\s]+$")
    has_letter_pat = re.compile(r"[a-zA-Z\u00C0-\u00FF]")
    
    # 1. compound.txt
    # Line-by-line, may contain spaces and hyphens. No comma splitting.
    filepath = os.path.join(target_dir, "compound.txt")
    if os.path.exists(filepath):
        print("[+] Processing compound.txt...")
        count = 0
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                word = line.strip()
                if word and valid_word_pat.match(word) and has_letter_pat.search(word):
                    unique_words.add(word)
                    count += 1
        print(f"    - Added {count:,} words. Total unique so far: {len(unique_words):,}")
    
    # 2. crosswd.txt
    # Line-by-line single words.
    filepath = os.path.join(target_dir, "crosswd.txt")
    if os.path.exists(filepath):
        print("[+] Processing crosswd.txt...")
        count = 0
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                word = line.strip()
                if word and valid_word_pat.match(word) and has_letter_pat.search(word):
                    unique_words.add(word)
                    count += 1
        print(f"    - Added {count:,} words. Total unique so far: {len(unique_words):,}")

    # 3. master.txt
    # Line-by-line.
    filepath = os.path.join(target_dir, "master.txt")
    if os.path.exists(filepath):
        print("[+] Processing master.txt...")
        count = 0
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                word = line.strip()
                if word and valid_word_pat.match(word) and has_letter_pat.search(word):
                    unique_words.add(word)
                    count += 1
        print(f"    - Added {count:,} words. Total unique so far: {len(unique_words):,}")

    # 4. single.txt
    # Line-by-line.
    filepath = os.path.join(target_dir, "single.txt")
    if os.path.exists(filepath):
        print("[+] Processing single.txt...")
        count = 0
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                word = line.strip()
                if word and valid_word_pat.match(word) and has_letter_pat.search(word):
                    unique_words.add(word)
                    count += 1
        print(f"    - Added {count:,} words. Total unique so far: {len(unique_words):,}")

    # 5. words.txt
    # Line-by-line.
    filepath = os.path.join(target_dir, "words.txt")
    if os.path.exists(filepath):
        print("[+] Processing words.txt...")
        count = 0
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                word = line.strip()
                if word and valid_word_pat.match(word) and has_letter_pat.search(word):
                    unique_words.add(word)
                    count += 1
        print(f"    - Added {count:,} words. Total unique so far: {len(unique_words):,}")

    # 6. words_alpha.txt
    # Line-by-line.
    filepath = os.path.join(target_dir, "words_alpha.txt")
    if os.path.exists(filepath):
        print("[+] Processing words_alpha.txt...")
        count = 0
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                word = line.strip()
                if word and valid_word_pat.match(word) and has_letter_pat.search(word):
                    unique_words.add(word)
                    count += 1
        print(f"    - Added {count:,} words. Total unique so far: {len(unique_words):,}")

    # 7. mthesaur.txt
    # Comma-separated list of synonyms on each line.
    filepath = os.path.join(target_dir, "mthesaur.txt")
    if os.path.exists(filepath):
        print("[+] Processing mthesaur.txt (comma-separated)...")
        count = 0
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                parts = line.split(',')
                for part in parts:
                    word = part.strip()
                    if word and valid_word_pat.match(word) and has_letter_pat.search(word):
                        unique_words.add(word)
                        count += 1
        print(f"    - Added {count:,} words. Total unique so far: {len(unique_words):,}")

    # 8. unigram_freq.txt
    # Format: word,count. Skip the first header line.
    filepath = os.path.join(target_dir, "unigram_freq.txt")
    if os.path.exists(filepath):
        print("[+] Processing unigram_freq.txt (CSV)...")
        count = 0
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            # Skip header
            header = f.readline()
            for line in f:
                if ',' in line:
                    word = line.split(',')[0].strip()
                    if word and valid_word_pat.match(word) and has_letter_pat.search(word):
                        unique_words.add(word)
                        count += 1
        print(f"    - Added {count:,} words. Total unique so far: {len(unique_words):,}")

    # 9. enwiktionary-ldatest-all-titles-in-ns0.txt
    # Large Wiktionary titles list. Skip the first header line.
    # Replace underscores with spaces. Filter non-ASCII foreign scripts.
    filepath = os.path.join(target_dir, "enwiktionary-ldatest-all-titles-in-ns0.txt")
    if os.path.exists(filepath):
        print("[+] Processing enwiktionary-ldatest-all-titles-in-ns0.txt (with underscore -> space replacement)...")
        count = 0
        skipped_non_english = 0
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            # Skip header
            header = f.readline()
            for idx, line in enumerate(f):
                raw_word = line.strip()
                if not raw_word:
                    continue
                # Normalize underscores to spaces
                word = raw_word.replace('_', ' ')
                
                # Check constraints
                if valid_word_pat.match(word) and has_letter_pat.search(word):
                    unique_words.add(word)
                    count += 1
                else:
                    skipped_non_english += 1
                
                if (idx + 1) % 2000000 == 0:
                    print(f"    - Processed {idx + 1:,} lines... Current unique: {len(unique_words):,}")
                    
        print(f"    - Added {count:,} words. Skipped {skipped_non_english:,} foreign/symbol lines.")
        print(f"    - Total unique so far: {len(unique_words):,}")

    print("=" * 60)
    print(f"[+] Deduplication complete. Sorting {len(unique_words):,} unique words...")
    sorted_words = sorted(list(unique_words))
    
    print(f"[+] Writing merged output to {output_filepath}...")
    # Use newline='\n' to write strictly LF line endings on Windows
    with open(output_filepath, 'w', encoding='utf-8', newline='\n') as out_f:
        for word in sorted_words:
            out_f.write(f"{word}\n")
            
    elapsed = time.time() - start_time
    print("=" * 60)
    print("PIPELINE SUCCESSFUL")
    print(f"  - Output File: {output_filepath}")
    print(f"  - Total Unique Words: {len(sorted_words):,}")
    print(f"  - Time Elapsed: {elapsed:.2f} seconds")
    print("=" * 60)

if __name__ == "__main__":
    main()
