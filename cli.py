import argparse
from pathlib import Path
import multiprocessing
from core import (
    calculate_sha256, 
    extract_indicators, 
    filemetadata, 
    extract_ml_features, 
    save_to_dataset,
    process_directory_multiprocessing,
    load_existing_hashes
)

def main():
    parser = argparse.ArgumentParser(description="Malware Static Analysis Tool")
    parser.add_argument("file", type=Path, help="Path to the binary file or folder to analyze")
    parser.add_argument("--extract", action="store_true", help="Extract unique IPs and URLs (Single-file mode only)")
    parser.add_argument("--save", type=Path, help="Path to save the analysis results as a csv")
    parser.add_argument("--is_malicious", action="store_true", help="Label the sample as malicious in the dataset")
    
    args = parser.parse_args()
    
    if args.file.is_dir() and args.extract:
        parser.error("--extract is only valid for single-file mode. Remove --extract when targeting a directory.")

    if args.file.is_dir():
        if not args.save:
            print("- Error: You must specify an output CSV file via `--save [path.csv]` when bulk scanning a directory.")
            return
            
        print(f"[*] Target is a directory. Entering Bulk Extraction Mode...")
        process_directory_multiprocessing(args.file, args.save, args.is_malicious)
        return 

    print(f"Analyzing file: {args.file.name}")
    try:
        sha256_hash = calculate_sha256(args.file)
        metadata = filemetadata(args.file)
        feature_dict = extract_ml_features(args.file, sha256_hash, args.is_malicious)
        
        print("---- Basic File Metadata ----")
        print(f"SHA256: {sha256_hash}")
        print(f"Entropy: {feature_dict.get('FileEntropy', 0.0):.4f}")  # read from feature_dict
        
        print("---- File Size and Modification Time ----")
        print(f"Size: {metadata['size']}")
        print(f"Type: {metadata['type']}")
        print(f"Last Modified: {metadata['last_modified']}")
        print(f"Creation Time: {metadata['creation_time']}\n")
        
        print("---- PE Details ----")
        if feature_dict:
            for key, value in feature_dict.items():
                print(f"{key}: {value}")
        else:
            print(f"- {args.file.name} is not a valid PE file.")
            
    except Exception as e:
        print(f"- Error calculating hash or entropy: {e}")
        return

    if args.extract:
        ips, urls = extract_indicators(args.file)
        
        print("\n---- Extracted Strings Resembling IPv4 Addresses ----")
        if len(ips) != 0:
            for i in ips:
                print(i)
        else:
            print("No IPs found")
            
        print("\n---- Extracted URLs ----")
        if len(urls) != 0:
            for u in urls:
                print(u)
        else:
            print("No URLs found")
            
    if args.save:
        if feature_dict:
            seen_hashes = load_existing_hashes(args.save)
            save_to_dataset(args.save, feature_dict, seen_hashes)
        else:
            print(f"- Skipped saving: {args.file.name} is not a valid PE file.")
    else:
        print("\n---- Dataset Row Preview ----")
        print(f"File: {args.file.name}")
        print(f"Malware Label: {int(args.is_malicious)}")
        print(f"Features Extracted: {len(feature_dict) if feature_dict else 0}")

if __name__ == "__main__":
    multiprocessing.freeze_support()
    main()