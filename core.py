import hashlib
import re
from pathlib import Path
from collections import Counter
import math
import datetime
import ipaddress
import pefile
import csv
import os
from typing import Dict, Any
from concurrent.futures import ProcessPoolExecutor, as_completed


ip_pattern = re.compile(
    br'(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}'
    br'(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)'
)
url_pattern = re.compile(br'https?://[a-zA-Z0-9\-\.]+(?:[a-zA-Z0-9\/?&=_-]+)?')

def calculate_sha256(file_path: Path) -> str:
    """
    Reads a file in chunks and calculates its SHA-256 hash.
    """
    chunk_size = 4096
    filehash = hashlib.new('sha256')
    with open(file_path, "rb") as infile:
        while True:
            chunk = infile.read(chunk_size)
            if not chunk:
                break
            filehash.update(chunk)
    return(filehash.hexdigest())

def extract_indicators(file_path: Path) -> tuple[list[str], list[str]]:
    chunk_size = 4096
    overlap_size = 1000
    remainder = b""
    
    extracted_ips = []
    extracted_urls = []
    
    with open(file_path, "rb") as infile:
        while True:
            chunk = infile.read(chunk_size)
            if not chunk and not remainder:
                break
            data_to_scan = remainder + chunk
            
            
            extracted_ips.extend(ip_pattern.findall(data_to_scan))
            extracted_urls.extend(url_pattern.findall(data_to_scan))
            
            if chunk == b"":
                remainder = b""
            else:
                remainder = data_to_scan[-overlap_size:]
                
    unique_decoded_ips = [ip.decode() for ip in dict.fromkeys(extracted_ips)]
    valid_ips = [ip for ip in unique_decoded_ips if is_valid_threat_intel_ip(ip)]            

    return (
        valid_ips,
        [url.decode() for url in dict.fromkeys(extracted_urls)]
    )
    

def calculate_entropy(data_input) -> float:
    """
    Calculates Shannon Entropy. 
    Can accept either a file path (Path/str) or raw bytes directly.
    """
    if isinstance(data_input, (str, Path)):
        with open(data_input, "rb") as infile:
            data = infile.read()
    elif isinstance(data_input, (bytes, bytearray)):
        data = data_input
    else:
        raise TypeError("Input must be a file path or raw bytes.")

    if not data:
        return 0.0

    entropy = 0
    data_len = len(data)
    counts = Counter(data)
    
    for count in counts.values():
        p = count / data_len
        entropy -= p * math.log2(p)
        
    return entropy

def filemetadata(file_path: Path) -> dict:
    """
    Extracts basic file metadata such as size, type, and timestamps.
    """
    file_stat = file_path.stat()
    file_size = file_stat.st_size
    mod_time = file_stat.st_mtime
    mod_datetime = datetime.datetime.fromtimestamp(mod_time).strftime("%Y-%m-%d %H:%M:%S")
    try:
        creation_time = file_stat.st_birthtime
    except AttributeError:
        creation_time = file_stat.st_ctime
    creation_datetime = datetime.datetime.fromtimestamp(creation_time).strftime("%Y-%m-%d %H:%M:%S")
    
    if file_size < 1024:
        size_str = f"{file_size} bytes"
    elif file_size < 1024**2:
        size_str = f"{file_size / 1024:.2f} KB"
    else: 
        size_str = f"{file_size / 1024**2:.2f} MB"
        
    file_type = "Unknown / Raw Data"
    if file_size > 0:
        try:
            with open(file_path, "rb") as f:
                magic_bytes = f.read(4)
                
                if magic_bytes.startswith(b'MZ'):
                    file_type = "Windows PE Executable"
                elif magic_bytes.startswith(b'\x7fELF'):
                    file_type = "Linux ELF Executable"
        except Exception:
            file_type = "Error Reading File Type"
    
    return {
        "size": size_str,
        "type" : file_type,
        "last_modified": mod_datetime,
        "creation_time": creation_datetime
    }
    
def is_valid_threat_intel_ip(ip_str: str) -> bool:
    """
    Returns True if the IP address is a plausible threat intelligence candidate.
    Filters private, loopback, link-local, and multicast addresses via is_global.
    Applies additional heuristics to reduce common false positives from
    version strings embedded in PE binaries.

    NOTE: The version string heuristic (filtering 1.0.0.0, 5.0.0.0, 6.0.0.0)
    introduces false negatives for legitimate infrastructure on those ranges.
    Consider context-aware filtering if high recall is required.
    """
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False

    # Reject private, loopback, link-local, multicast, etc.
    if not ip.is_global:
        return False

    # Heuristic: filter common version-string false positives (e.g. "1.0.0.0",
    # "5.0.0.0"). These appear frequently as binary artifacts rather than real IPs.
    # Trade-off: may produce false negatives for C2 on Cloudflare or DoD ranges.
    VERSION_STRING_IPS = {"1.0.0.0", "5.0.0.0", "6.0.0.0"}
    if ip_str in VERSION_STRING_IPS:
        return False

    return True
    

def extract_ml_features(file_path: Path, sha256_hash: str, is_malicious: bool) -> Dict[str, Any]:
    """
    Extracts machine learning features from a PE file. 
    Returns a dictionary of features. If the file is not a valid PE, returns an empty dictionary.
    """
    try:
        pe = pefile.PE(file_path)
    except pefile.PEFormatError:
        return {}
    
    try:
        features = {}

        features["sha256"] = sha256_hash
        features["malware"] = int(is_malicious)
        features["file_entropy"] = calculate_entropy(file_path)

        DOS_HEADER_FIELDS = [
            "e_magic", "e_cblp", "e_cp", "e_crlc", "e_cparhdr", "e_minalloc", 
            "e_maxalloc", "e_ss", "e_sp", "e_csum", "e_ip", "e_cs", 
            "e_lfarlc", "e_ovno", "e_oemid", "e_oeminfo", "e_lfanew"
        ]

        FILE_HEADER_FIELDS = [
            "Machine", "NumberOfSections", "TimeDateStamp", 
            "PointerToSymbolTable", "NumberOfSymbols", 
            "SizeOfOptionalHeader", "Characteristics"
        ]

        OPTIONAL_HEADER_FIELDS = [
            "Magic", "MajorLinkerVersion", "MinorLinkerVersion", "SizeOfCode", 
            "SizeOfInitializedData", "SizeOfUninitializedData", "AddressOfEntryPoint", 
            "BaseOfCode", "ImageBase", "SectionAlignment", "FileAlignment", 
            "MajorOperatingSystemVersion", "MinorOperatingSystemVersion", 
            "MajorImageVersion", "MinorImageVersion", "MajorSubsystemVersion", 
            "MinorSubsystemVersion", "SizeOfHeaders", "CheckSum", "SizeOfImage", 
            "Subsystem", "DllCharacteristics", "SizeOfStackReserve", "SizeOfStackCommit", 
            "SizeOfHeapReserve", "SizeOfHeapCommit", "LoaderFlags", "NumberOfRvaAndSizes"
        ]

        features.update({field: getattr(pe.DOS_HEADER, field, 0) for field in DOS_HEADER_FIELDS})
        features.update({field: getattr(pe.FILE_HEADER, field, 0) for field in FILE_HEADER_FIELDS})
        features.update({field: getattr(pe.OPTIONAL_HEADER, field, 0) for field in OPTIONAL_HEADER_FIELDS})

        entropies = []
        raw_sizes = []
        virtual_sizes = []
        physical_ptrs = []
        virtual_addrs = []
        characteristics = []


        ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        ep_section_entropy = 0.0
        ep_in_valid_section = 0
        ep_section_is_executable = 0

        for section in pe.sections:
            if section.VirtualAddress <= ep < (section.VirtualAddress + section.Misc_VirtualSize):
                ep_in_valid_section = 1
                ep_section_entropy = calculate_entropy(section.get_data())
                ep_section_is_executable = 1 if (section.Characteristics & 0x20000000) else 0
                break

        dll_count = 0
        ordinal_import_count = 0

        if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT') and pe.DIRECTORY_ENTRY_IMPORT:
            dll_count = len(pe.DIRECTORY_ENTRY_IMPORT)
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                for imp in entry.imports:
                    if imp.name is None:   # imported by ordinal, not name
                        ordinal_import_count += 1

        features["dll_count"] = dll_count
        features["ordinal_import_count"] = ordinal_import_count
        features["ep_in_valid_section"] = ep_in_valid_section
        features["ep_section_entropy"] = ep_section_entropy
        features["ep_section_is_executable"] = ep_section_is_executable
        features["total_raw_section_size"] = sum(raw_sizes)
        features["section_min_entropy"] = min(entropies) if entropies else 0
        features["section_max_entropy"] = max(entropies) if entropies else 0
        high_entropy_sections = sum(1 for e in entropies if e > 7.0)
        features["section_mean_entropy"] = sum(entropies) / len(entropies) if entropies else 0
        features["section_entropy_stddev"] = ((sum((e - features["section_mean_entropy"])**2 for e in entropies) / len(entropies)) ** 0.5
            if entropies else 0
        )
        features["high_entropy_sections_count"] = high_entropy_sections
        features["section_min_rawsize"] = min(raw_sizes) if raw_sizes else 0
        features["section_max_rawsize"] = max(raw_sizes) if raw_sizes else 0
        features["section_min_virtualsize"] = min(virtual_sizes) if virtual_sizes else 0
        features["section_max_virtualsize"] = max(virtual_sizes) if virtual_sizes else 0
        
        features["section_min_physical"] = min(physical_ptrs) if physical_ptrs else 0
        features["section_max_physical"] = max(physical_ptrs) if physical_ptrs else 0
        features["section_min_virtual"] = min(virtual_addrs) if virtual_addrs else 0
        features["section_max_virtual"] = max(virtual_addrs) if virtual_addrs else 0
        
        features["section_min_characteristics"] = min(characteristics) if characteristics else 0
        features["section_max_characteristics"] = max(characteristics) if characteristics else 0
        features["section_main_characteristics"] = characteristics[0] if characteristics else 0
        file_size_bytes = file_path.stat().st_size
        features["image_to_file_size_ratio"] = (features["SizeOfImage"] / file_size_bytes if file_size_bytes > 0 else 0)
        
        resource_count = 0
        resource_max_entropy = 0.0

        if hasattr(pe, 'DIRECTORY_ENTRY_RESOURCE'):
            for resource_type in pe.DIRECTORY_ENTRY_RESOURCE.entries:
                if hasattr(resource_type, 'directory'):
                    for resource_id in resource_type.directory.entries:
                        if hasattr(resource_id, 'directory'):
                            for resource_lang in resource_id.directory.entries:
                                resource_count += 1
                                offset = resource_lang.data.struct.OffsetToData
                                size = resource_lang.data.struct.Size
                                try:
                                    data = pe.get_data(offset, size)
                                    resource_max_entropy = max(resource_max_entropy, calculate_entropy(data))
                                except Exception:
                                    pass

        features["resource_count"] = resource_count
        features["resource_max_entropy"] = resource_max_entropy

        API_DYNAMIC_RESOLUTION = {
            "loadlibrarya", "loadlibraryw", "loadlibraryexa", "loadlibraryexw", "getprocaddress"
        }
        
        API_INJECTION = {
            "VirtualAlloc","VirtualProtect","virtualallocex","NtAllocateVirtualMemory", "writeprocessmemory", "createremotethread", "ntqueueapcthread", "rtlcreateuserthread", "setthreadcontext"
        }
        API_EVASION = {
            "isdebuggerpresent", "checkremotedebuggerpresent", "outputdebugstringa","findwindowa", "gettickcount", "sleep","NtQueryInformationProcess","QueryPerformanceCounter","GetForegroundWindow","GetUserDefaultUILanguag","GetSystemDefaultUILanguage"
        }
        API_STEALERS = {
            "samiconnect", "lsaopenpolicy", "minidumpwritedump", "getasynckeystate"
        }
        API_NETWORKING = {
            "internetconnecta", "httpsendrequesta", "wsastartup", "getaddrinfo"
        }

        total_suspicious_imports = 0
        count_injection = 0
        count_evasion = 0
        count_stealers = 0
        count_networking = 0

        if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT') and pe.DIRECTORY_ENTRY_IMPORT:
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                if hasattr(entry, 'imports') and entry.imports:
                    for imp in entry.imports:
                        if imp.name:
                            try:
                                func_name = imp.name.decode('utf-8', errors='ignore').strip().lower()
                            except Exception:
                                continue

                            is_suspicious = False
                            
                            if func_name in API_INJECTION:
                                count_injection += 1
                                is_suspicious = True
                            if func_name in API_DYNAMIC_RESOLUTION:
                                count_injection += 1  # also counts towards injection category
                                is_suspicious = True
                            if func_name in API_EVASION:
                                count_evasion += 1
                                is_suspicious = True
                            if func_name in API_STEALERS:
                                count_stealers += 1
                                is_suspicious = True
                            if func_name in API_NETWORKING:
                                count_networking += 1
                                is_suspicious = True
                                
                            if is_suspicious:
                                total_suspicious_imports += 1

        features["suspicious_import_functions"] = total_suspicious_imports
        features["api_count_injection"] = count_injection
        features["api_count_evasion"] = count_evasion
        features["api_count_stealers"] = count_stealers
        features["api_count_networking"] = count_networking
        features["checksum_is_valid"] = 1 if pe.verify_checksum() else 0
        
        STANDARD_SECTIONS = {
            ".text", ".data", ".rdata", ".idata", ".rsrc", ".reloc", 
            ".bss", ".edata", ".pdata", ".tls", ".crt", ".shared", ".clrcf"
        }
        
        PACKER_SIGNATURES = {
            "upx0", "upx1", "upx2", "upx3",      # UPX Packer
            "mpress1", "mpress2",                # MPRESS Compiler/Packer
            ".vmp0", ".vmp1", ".vmp2",           # VMProtect Software Protector
            ".aspack", "aspack", "adata",        # ASPack
            ".themida", "themida",               # Themida Protector
            ".pec1", ".pec2", "pecompact"        # PECompact
        }

        suspicious_section_count = 0
        is_packed_upx = 0
        is_packed_vmp = 0

        for section in pe.sections:
            raw_name = section.Name
            try:
                # Prevent parsing crashes
                cleaned_name = raw_name.decode('utf-8', errors='ignore').strip('\x00').strip().lower()
            except Exception:
                cleaned_name = ""

            if not cleaned_name:
                suspicious_section_count += 1
                continue

            if not cleaned_name.isprintable():
                suspicious_section_count += 1
                continue

            if cleaned_name in PACKER_SIGNATURES:
                suspicious_section_count += 1
                if "upx" in cleaned_name:
                    is_packed_upx = 1
                if "vmp" in cleaned_name:
                    is_packed_vmp = 1
                continue

            if cleaned_name not in STANDARD_SECTIONS:
                if not cleaned_name.startswith('.'):
                    suspicious_section_count += 1
            
        features["suspicious_name_sections"] = suspicious_section_count
        features["is_packed_upx"] = is_packed_upx
        features["is_packed_vmp"] = is_packed_vmp

        total_imports = 0
        if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT') and pe.DIRECTORY_ENTRY_IMPORT:
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                if entry.imports:
                    total_imports += len(entry.imports)
                    
        features["directory_entry_import"] = 1 if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT') else 0
        features["directory_entry_import_size"] = total_imports
        features["directory_entry_export"] = (len(pe.DIRECTORY_ENTRY_EXPORT.symbols)if hasattr(pe, 'DIRECTORY_ENTRY_EXPORT')else 0 )
        total_code_size = features.get("size_of_code", 0)
        features["import_density"] = total_code_size / (total_imports if total_imports > 0 else 1)
        
        data_dirs = pe.OPTIONAL_HEADER.DATA_DIRECTORY
        
        features["image_directory_entry_export"] = data_dirs[0].VirtualAddress if len(data_dirs) > 0 else 0
        features["image_directory_entry_import"] = data_dirs[1].VirtualAddress if len(data_dirs) > 1 else 0
        features["image_directory_entry_resource"] = data_dirs[2].VirtualAddress if len(data_dirs) > 2 else 0
        features["image_directory_entry_exception"] = data_dirs[3].VirtualAddress if len(data_dirs) > 3 else 0
        features["image_directory_entry_security"] = data_dirs[4].VirtualAddress if len(data_dirs) > 4 else 0
        features["has_wx_section"] = 1 if any((s.Characteristics & 0x80000000 and s.Characteristics & 0x20000000) for s in pe.sections) else 0
        features["has_tls_callbacks"] = 1 if hasattr(pe, 'DIRECTORY_ENTRY_TLS') else 0
        features["Imphash"] = pe.get_imphash() # string; encode with LabelEncoder or hash before training
        data_dirs = pe.OPTIONAL_HEADER.DATA_DIRECTORY
        has_security_dir = len(data_dirs) > 4
        features["is_signed"] = 1 if (has_security_dir and data_dirs[4].VirtualAddress > 0 and data_dirs[4].Size > 0) else 0
        if hasattr(pe, 'RICH_HEADER') and pe.RICH_HEADER and hasattr(pe.RICH_HEADER, 'values'):
            features["rich_header_entries"] = len(pe.RICH_HEADER.values) // 2
        else:
            features["rich_header_entries"] = 0
        has_debug_path = 0
        if hasattr(pe, 'DIRECTORY_ENTRY_DEBUG'):
            for debug_entry in pe.DIRECTORY_ENTRY_DEBUG:
                if hasattr(debug_entry, 'entry') and getattr(debug_entry.entry, 'PdbFileName', None):
                    has_debug_path = 1
                break
        features["has_debug_path"] = has_debug_path
        return features
    finally:
        pe.close()  # Free file handles

def load_existing_hashes(csv_path: Path) -> set:
    """
    Read the existing CSV and return a set of all SHA256 hashes already present.
    Returns an empty set if the file does not exist.
    """
    seen = set()
    if not csv_path.exists():
        return seen
    try:
        with open(csv_path, mode="r", newline="", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                h = row.get("Hash_SHA256_Name")
                if h:
                    seen.add(h)
    except Exception as e:
        print(f"Warning: could not load existing hashes from {csv_path}: {e}")
    return seen


def save_to_dataset(csv_path: Path, feature_dict: dict, seen_hashes: set):
    """
    Append a feature row to the corpus CSV.
    seen_hashes is an in-memory set maintained by the caller; this function
    updates it after a successful write.
    """
    current_hash = feature_dict.get("Hash_SHA256_Name")
    
    if current_hash and current_hash in seen_hashes:
        print(f"Skipped: hash {current_hash[:12]}... already in corpus.")
        return
    
    fieldnames = list(feature_dict.keys())
    file_exists = csv_path.exists()
    
    with open(csv_path, mode="a", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=fieldnames)
        if not file_exists:
            writer.writeheader()
        writer.writerow(feature_dict)
    
    if current_hash:
        seen_hashes.add(current_hash)  # update in-place so caller's set stays current
    
    print(f"Appended features to {csv_path}")
        

def _mp_worker_task(file_path: Path, is_malicious: bool) -> dict:
    """
    Internal worker function executed across separate background processes.
    Extracts features without touching the disk CSV to avoid race conditions.
    """
    try:
        sha256_hash = calculate_sha256(file_path)
        feature_dict = extract_ml_features(file_path, sha256_hash, is_malicious)
        return feature_dict
    except pefile.PEFormatError:
        # Expected: file is not a valid PE. Not an error worth logging at WARNING level.
        return {}
    except Exception as e:
        # Unexpected: return a sentinel so the caller can distinguish and log it.
        return {"_worker_error": f"{type(e).__name__}: {e}", "_file": str(file_path)}

def process_directory_multiprocessing(directory_path: Path, csv_path: Path, is_malicious: bool):
    VALID_EXTENSIONS = {'.exe', '.dll', '.sys', '.scr', '.cpl'}
    file_list = [
        f for f in directory_path.rglob("*")
        if f.is_file() and f.suffix.lower() in VALID_EXTENSIONS
    ]
    total_files = len(file_list)
    
    if total_files == 0:
        print(f"No files found in directory: {directory_path}")
        return

    print(f"[*] Found {total_files} files to process.")
    
    # Load existing hashes once - O(N) startup cost, O(1) per-sample lookup thereafter
    seen_hashes = load_existing_hashes(csv_path)
    print(f"Loaded {len(seen_hashes)} existing hashes from corpus.")
    
    print(f"Spawning multiprocessing pool...")
    success_count = 0
    skipped_count = 0

    with ProcessPoolExecutor() as executor:
        future_to_file = {
            executor.submit(_mp_worker_task, file_path, is_malicious): file_path
            for file_path in file_list
        }
        for future in as_completed(future_to_file):
            file_path = future_to_file[future]
            try:
                feature_dict = future.result()
                if not feature_dict:
                    skipped_count += 1  # non-PE file, expected
                elif "_worker_error" in feature_dict:
                    print(f"[-] Worker error on {file_path.name}: {feature_dict['_worker_error']}")
                    skipped_count += 1
                else:
                    save_to_dataset(csv_path, feature_dict, seen_hashes)
                    success_count += 1
            except Exception as e:
                print(f"[-] Future exception on {file_path.name}: {e}")
                skipped_count += 1  
    
    print(f"\n Run complete.")
    print(f"    - Analyzed and saved: {success_count}")
    print(f"    - Skipped:            {skipped_count}")