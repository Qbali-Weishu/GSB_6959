#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import argparse
import os
import re
import json
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Dict, Any, Optional, Tuple
from io import StringIO


class SensitiveScanner:
    COMMON_ENCODINGS = [
        'utf-8', 'utf-8-sig', 'gbk', 'gb2312', 'gb18030',
        'utf-16', 'utf-16-le', 'utf-16-be',
        'utf-32', 'utf-32-le', 'utf-32-be',
        'iso-8859-1', 'latin-1', 'cp1252', 'shift_jis', 'euc-jp'
    ]
    
    CHUNK_SIZE = 10 * 1024 * 1024  # 10MB per chunk
    
    def __init__(self, root_dir: str, rules_file: str, max_file_size: int, 
                 max_workers: int, output_file: str):
        self.root_dir = root_dir
        self.rules_file = rules_file
        self.max_file_size = max_file_size
        self.max_workers = max_workers
        self.output_file = output_file
        self.rules: List[Dict[str, Any]] = []
        self.results: List[Dict[str, Any]] = []
        self.lock = threading.Lock()
        self._completed_files = 0
        self._total_files = 0
        
    def load_rules(self) -> None:
        try:
            with open(self.rules_file, 'r', encoding='utf-8') as f:
                rules_data = json.load(f)
                self.rules = rules_data.get('rules', [])
        except Exception as e:
            print(f"Error loading rules file: {e}")
            self.rules = []
            return
        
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
    
    def _try_decode(self, content: bytes) -> Tuple[Optional[str], Optional[str]]:
        for encoding in self.COMMON_ENCODINGS:
            try:
                decoded = content.decode(encoding)
                return decoded, encoding
            except (UnicodeDecodeError, UnicodeError, LookupError):
                continue
        return None, None
    
    def _read_file_with_encoding(self, file_path: str) -> Tuple[Optional[str], Optional[str]]:
        try:
            with open(file_path, 'rb') as f:
                content = f.read()
            return self._try_decode(content)
        except Exception:
            return None, None
    
    def _read_file_in_chunks(self, file_path: str, chunk_size: int = CHUNK_SIZE):
        try:
            file_size = os.path.getsize(file_path)
            if file_size <= chunk_size:
                content, encoding = self._read_file_with_encoding(file_path)
                if content is not None:
                    yield content, 0, encoding
                return
            
            with open(file_path, 'rb') as f:
                offset = 0
                while True:
                    chunk = f.read(chunk_size)
                    if not chunk:
                        break
                    
                    content, encoding = self._try_decode(chunk)
                    if content is not None:
                        yield content, offset, encoding
                    
                    offset += len(chunk)
        except Exception:
            return
    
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
        
        if file_size <= self.CHUNK_SIZE:
            content, encoding = self._read_file_with_encoding(file_path)
            if content is None:
                return file_results
            
            for rule in self.rules:
                if 'compiled' not in rule:
                    continue
                
                try:
                    matches = list(rule['compiled'].finditer(content))
                    for match in matches:
                        matched_text = match.group()
                        start = match.start()
                        end = match.end()
                        
                        context_start = max(0, start - 30)
                        context_end = min(len(content), end + 30)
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
                            'encoding': encoding
                        }
                        
                        if not self._is_duplicate_match(result, file_results):
                            file_results.append(result)
                except Exception as e:
                    print(f"Warning: Error applying rule '{rule.get('name', 'Unknown')}' to {file_path}: {e}")
                    continue
        else:
            total_offset = 0
            for chunk, chunk_offset, encoding in self._read_file_in_chunks(file_path):
                for rule in self.rules:
                    if 'compiled' not in rule:
                        continue
                    
                    try:
                        matches = list(rule['compiled'].finditer(chunk))
                        for match in matches:
                            matched_text = match.group()
                            start = chunk_offset + match.start()
                            end = chunk_offset + match.end()
                            
                            context_start = max(0, match.start() - 30)
                            context_end = min(len(chunk), match.end() + 30)
                            context = chunk[context_start:context_end]
                            context = re.sub(r'\n', ' ', context)
                            
                            result = {
                                'file_path': file_path,
                                'rule_name': rule.get('name', 'Unknown'),
                                'rule_description': rule.get('description', ''),
                                'matched_text': matched_text,
                                'context': context,
                                'start_position': start,
                                'end_position': end,
                                'encoding': encoding
                            }
                            
                            if not self._is_duplicate_match(result, file_results):
                                file_results.append(result)
                    except Exception as e:
                        print(f"Warning: Error applying rule '{rule.get('name', 'Unknown')}' to {file_path}: {e}")
                        continue
                
                total_offset += len(chunk)
        
        return file_results
    
    def _increment_progress(self) -> int:
        with self.lock:
            self._completed_files += 1
            return self._completed_files
    
    def scan(self) -> None:
        self.load_rules()
        
        if not self.rules:
            print("No valid rules loaded. Exiting.")
            return
        
        files_to_scan = self.get_files_to_scan()
        self._total_files = len(files_to_scan)
        self._completed_files = 0
        
        print(f"Found {self._total_files} files to scan.")
        print(f"Using {self.max_workers} threads for concurrent scanning.")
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
                                    print(f"[HIT] {result['rule_name']}: {result['file_path']}")
                                    print(f"      Matched: {result['matched_text']}")
                                    print(f"      Context: {result['context']}")
                                    print()
                except Exception as e:
                    print(f"Error processing {file_path}: {e}")
                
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
        output_file=args.output
    )
    
    print("=" * 60)
    print("Sensitive Information Scanner")
    print("=" * 60)
    print(f"Scan directory: {args.dir}")
    print(f"Rules file: {args.rules}")
    print(f"Max file size: {args.max_size} bytes ({args.max_size/(1024*1024):.2f} MB)")
    print(f"Threads: {args.threads}")
    print(f"Output file: {args.output}")
    print("=" * 60)
    print()
    
    scanner.scan()
    scanner.save_results()
    
    return 0


if __name__ == '__main__':
    exit(main())
