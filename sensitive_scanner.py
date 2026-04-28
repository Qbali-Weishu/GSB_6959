#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import argparse
import codecs
import os
import re
import json
import threading
import traceback
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Dict, Any, Optional, Tuple, Generator


class SensitiveScanner:
    COMMON_ENCODINGS = [
        'utf-8', 'utf-8-sig', 'gbk', 'gb2312', 'gb18030',
        'utf-16', 'utf-16-le', 'utf-16-be',
        'utf-32', 'utf-32-le', 'utf-32-be',
        'iso-8859-1', 'latin-1', 'cp1252', 'shift_jis', 'euc-jp'
    ]
    
    DEFAULT_CHUNK_SIZE = 10 * 1024 * 1024  # 10MB per chunk
    OVERLAP_SIZE = 4 * 1024  # 4KB overlap to catch cross-chunk matches
    TEXT_CHECK_SIZE = 8192  # Check first 8KB for text file detection
    MAX_MATCH_LENGTH = 1024  # Maximum expected match length
    
    def __init__(self, root_dir: str, rules_file: str, max_file_size: int, 
                 max_workers: int, output_file: str, chunk_size: Optional[int] = None):
        self.root_dir = root_dir
        self.rules_file = rules_file
        self.max_file_size = max_file_size
        self.max_workers = max_workers
        self.output_file = output_file
        self.chunk_size = chunk_size if chunk_size else self.DEFAULT_CHUNK_SIZE
        self.rules: List[Dict[str, Any]] = []
        self.results: List[Dict[str, Any]] = []
        self.lock = threading.Lock()
        self._completed_files = 0
        self._total_files = 0
        
    def _get_line_number(self, content: str, position: int) -> int:
        return content.count('\n', 0, position) + 1
    
    def load_rules(self) -> bool:
        try:
            with open(self.rules_file, 'r', encoding='utf-8') as f:
                rules_data = json.load(f)
                self.rules = rules_data.get('rules', [])
        except Exception as e:
            print(f"Error loading rules file: {e}")
            print(traceback.format_exc())
            self.rules = []
            return False
        
        valid_rules = []
        for rule in self.rules:
            if 'pattern' not in rule:
                continue
            try:
                rule['compiled'] = re.compile(rule['pattern'])
                valid_rules.append(rule)
            except re.error as e:
                print(f"Warning: Invalid regex pattern in rule '{rule.get('name', 'Unknown')}': {e}")
                continue
        
        self.rules = valid_rules
        print(f"Loaded {len(self.rules)} valid rules.")
        return len(self.rules) > 0
    
    def _is_likely_text_file(self, file_path: str) -> bool:
        try:
            with open(file_path, 'rb') as f:
                chunk = f.read(self.TEXT_CHECK_SIZE)
                if b'\x00' in chunk:
                    return False
            return True
        except Exception:
            return False
    
    def _try_decode(self, content: bytes) -> Tuple[Optional[str], Optional[str]]:
        for encoding in self.COMMON_ENCODINGS:
            try:
                decoded = content.decode(encoding)
                return decoded, encoding
            except (UnicodeDecodeError, UnicodeError, LookupError):
                continue
        return None, None
    
    def _detect_encoding(self, file_path: str) -> Optional[str]:
        try:
            with open(file_path, 'rb') as f:
                sample = f.read(self.TEXT_CHECK_SIZE * 2)
            _, encoding = self._try_decode(sample)
            return encoding
        except Exception:
            return None
    
    def _read_file_with_encoding(self, file_path: str) -> Tuple[Optional[str], Optional[str]]:
        try:
            encoding = self._detect_encoding(file_path)
            if encoding:
                with open(file_path, 'rb') as f:
                    content = f.read()
                try:
                    decoded = content.decode(encoding)
                    return decoded, encoding
                except Exception:
                    pass
            
            with open(file_path, 'rb') as f:
                content = f.read()
            return self._try_decode(content)
        except Exception:
            return None, None
    
    def _read_file_in_chunks(self, file_path: str, encoding: str, chunk_size: int) -> Generator[Tuple[str, int], None, None]:
        try:
            file_size = os.path.getsize(file_path)
            
            if file_size <= chunk_size:
                content, _ = self._read_file_with_encoding(file_path)
                if content is not None:
                    yield content, 0
                return
            
            decoder = codecs.getincrementaldecoder(encoding)(errors='replace')
            buffer = b''
            
            with open(file_path, 'rb') as f:
                offset = 0
                while True:
                    chunk = f.read(chunk_size)
                    if not chunk:
                        if buffer:
                            try:
                                decoded = decoder.decode(buffer, final=True)
                                if decoded:
                                    yield decoded, offset
                            except Exception:
                                pass
                        break
                    
                    buffer += chunk
                    
                    try:
                        decoded = decoder.decode(buffer, final=False)
                        if decoded:
                            yield decoded, offset
                        
                        buffer = b''
                        offset += len(chunk)
                    except Exception:
                        break
        except Exception:
            return
    
    def _apply_rules_to_content(self, content: str, file_path: str, encoding: str, 
                                 base_offset: int = 0) -> List[Dict[str, Any]]:
        chunk_results = []
        
        for rule in self.rules:
            if 'compiled' not in rule:
                continue
            
            try:
                matches = list(rule['compiled'].finditer(content))
                for match in matches:
                    matched_text = match.group()
                    start = base_offset + match.start()
                    end = base_offset + match.end()
                    line_number = self._get_line_number(content, match.start())
                    
                    context_start = max(0, match.start() - 30)
                    context_end = min(len(content), match.end() + 30)
                    context = content[context_start:context_end]
                    context = re.sub(r'\n', ' ', context)
                    
                    result = {
                        'file_path': file_path,
                        'rule_name': rule.get('name', 'Unknown'),
                        'rule_description': rule.get('description', ''),
                        'matched_text': matched_text,
                        'context': context,
                        'start_position': start,
                        'end_position': end,
                        'line_number': line_number,
                        'encoding': encoding
                    }
                    
                    if not self._is_duplicate_match(result, chunk_results):
                        chunk_results.append(result)
            except Exception as e:
                print(f"Warning: Error applying rule '{rule.get('name', 'Unknown')}' to {file_path}: {e}")
                print(traceback.format_exc())
                continue
        
        return chunk_results
    
    def get_files_to_scan(self) -> List[str]:
        files_to_scan = []
        for root, dirs, files in os.walk(self.root_dir):
            for file_name in files:
                file_path = os.path.join(root, file_name)
                try:
                    if os.path.getsize(file_path) <= self.max_file_size:
                        files_to_scan.append(file_path)
                except OSError:
                    continue
        return files_to_scan
    
    def _is_duplicate_match(self, result: Dict[str, Any], existing_results: List[Dict[str, Any]]) -> bool:
        for existing in existing_results:
            if (existing['file_path'] == result['file_path'] and
                existing['start_position'] == result['start_position'] and
                existing['end_position'] == result['end_position']):
                return True
        return False
    
    def scan_file(self, file_path: str) -> List[Dict[str, Any]]:
        file_results = []
        file_size = 0
        
        try:
            file_size = os.path.getsize(file_path)
        except Exception:
            return file_results
        
        if file_size > self.max_file_size:
            return file_results
        
        if not self._is_likely_text_file(file_path):
            return file_results
        
        encoding = self._detect_encoding(file_path)
        if not encoding:
            return file_results
        
        actual_chunk_size = self.chunk_size
        if file_size < actual_chunk_size * 2:
            actual_chunk_size = file_size
        
        try:
            if file_size <= actual_chunk_size:
                content, used_encoding = self._read_file_with_encoding(file_path)
                if content is None:
                    return file_results
                
                chunk_results = self._apply_rules_to_content(content, file_path, used_encoding, 0)
                for result in chunk_results:
                    if not self._is_duplicate_match(result, file_results):
                        file_results.append(result)
            else:
                overlap = min(self.OVERLAP_SIZE, actual_chunk_size // 2)
                total_offset = 0
                
                with open(file_path, 'rb') as f:
                    prev_chunk_tail = b''
                    
                    while True:
                        chunk = f.read(actual_chunk_size)
                        if not chunk:
                            break
                        
                        chunk_with_overlap = prev_chunk_tail + chunk
                        
                        try:
                            content = chunk_with_overlap.decode(encoding, errors='replace')
                            base_offset = total_offset - len(prev_chunk_tail)
                            
                            chunk_results = self._apply_rules_to_content(
                                content, file_path, encoding, base_offset
                            )
                            
                            for result in chunk_results:
                                if (result['start_position'] >= total_offset or 
                                    result['end_position'] > total_offset):
                                    if not self._is_duplicate_match(result, file_results):
                                        file_results.append(result)
                        except Exception as e:
                            print(f"Warning: Error processing chunk in {file_path}: {e}")
                            print(traceback.format_exc())
                        
                        prev_chunk_tail = chunk[-overlap:] if len(chunk) >= overlap else chunk
                        total_offset += len(chunk)
                        
        except Exception as e:
            print(f"Error scanning file {file_path}: {e}")
            print(traceback.format_exc())
        
        return file_results
    
    def _increment_progress(self) -> int:
        with self.lock:
            self._completed_files += 1
            return self._completed_files
    
    def scan(self) -> None:
        if not self.load_rules():
            print("No valid rules loaded. Exiting.")
            return
        
        files_to_scan = self.get_files_to_scan()
        self._total_files = len(files_to_scan)
        self._completed_files = 0
        
        print(f"Found {self._total_files} files to scan.")
        print(f"Using {self.max_workers} threads for concurrent scanning.")
        print(f"Chunk size: {self.chunk_size / (1024*1024):.2f} MB")
        print("-" * 60)
        
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_file = {executor.submit(self.scan_file, file_path): file_path 
                             for file_path in files_to_scan}
            
            for future in as_completed(future_to_file):
                file_path = future_to_file[future]
                try:
                    file_results = future.result()
                    if file_results:
                        with self.lock:
                            for result in file_results:
                                if not self._is_duplicate_match(result, self.results):
                                    self.results.append(result)
                                    print(f"[HIT] {result['rule_name']}: {result['file_path']} (Line {result['line_number']})")
                                    print(f"      Matched: {result['matched_text']}")
                                    print(f"      Context: {result['context']}")
                                    print()
                except Exception as e:
                    print(f"Error processing {file_path}: {e}")
                    print(traceback.format_exc())
                
                completed = self._increment_progress()
                if completed % 10 == 0 or completed == self._total_files:
                    print(f"Progress: {completed}/{self._total_files} files scanned ({(completed/self._total_files)*100:.1f}%)")
    
    def save_results(self) -> None:
        output_data = {
            'summary': {
                'total_files_scanned': self._total_files,
                'total_hits': len(self.results),
                'unique_files_hit': len(set(r['file_path'] for r in self.results))
            },
            'results': self.results
        }
        
        with open(self.output_file, 'w', encoding='utf-8') as f:
            json.dump(output_data, f, ensure_ascii=False, indent=2)
        
        print("-" * 60)
        print(f"Scan completed! Results saved to: {self.output_file}")
        print(f"Summary: {output_data['summary']['total_hits']} hits in {output_data['summary']['unique_files_hit']} files")


def main():
    parser = argparse.ArgumentParser(
        description='Sensitive Information Scanner - Scan files for passwords, tokens, and other sensitive data'
    )
    
    parser.add_argument(
        '--dir', '-d', 
        required=True, 
        help='Root directory to scan recursively'
    )
    
    parser.add_argument(
        '--rules', '-r', 
        required=True, 
        help='Path to the rules JSON file'
    )
    
    parser.add_argument(
        '--max-size', '-s', 
        type=int, 
        default=10*1024*1024, 
        help='Maximum file size in bytes (default: 10MB)'
    )
    
    parser.add_argument(
        '--chunk-size', '-c', 
        type=int, 
        default=10*1024*1024, 
        help='Chunk size in bytes for large file processing (default: 10MB)'
    )
    
    parser.add_argument(
        '--threads', '-t', 
        type=int, 
        default=4, 
        help='Number of concurrent threads (default: 4)'
    )
    
    parser.add_argument(
        '--output', '-o', 
        required=True, 
        help='Output JSON file path for scan results'
    )
    
    args = parser.parse_args()
    
    if not os.path.isdir(args.dir):
        print(f"Error: Directory '{args.dir}' does not exist.")
        return 1
    
    if not os.path.isfile(args.rules):
        print(f"Error: Rules file '{args.rules}' does not exist.")
        return 1
    
    scanner = SensitiveScanner(
        root_dir=args.dir,
        rules_file=args.rules,
        max_file_size=args.max_size,
        max_workers=args.threads,
        output_file=args.output,
        chunk_size=args.chunk_size
    )
    
    print("=" * 60)
    print("Sensitive Information Scanner")
    print("=" * 60)
    print(f"Scan directory: {args.dir}")
    print(f"Rules file: {args.rules}")
    print(f"Max file size: {args.max_size} bytes ({args.max_size/(1024*1024):.2f} MB)")
    print(f"Chunk size: {args.chunk_size} bytes ({args.chunk_size/(1024*1024):.2f} MB)")
    print(f"Threads: {args.threads}")
    print(f"Output file: {args.output}")
    print("=" * 60)
    print()
    
    scanner.scan()
    scanner.save_results()
    
    return 0


if __name__ == '__main__':
    exit(main())
