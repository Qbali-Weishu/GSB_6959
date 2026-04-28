#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import argparse
import os
import re
import json
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Dict, Any, Optional


class SensitiveScanner:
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
        
    def load_rules(self) -> None:
        with open(self.rules_file, 'r', encoding='utf-8') as f:
            rules_data = json.load(f)
            self.rules = rules_data.get('rules', [])
        
        for rule in self.rules:
            if 'pattern' in rule:
                rule['compiled'] = re.compile(rule['pattern'])
    
    def is_text_file(self, file_path: str) -> bool:
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                f.read(1024)
            return True
        except (UnicodeDecodeError, UnicodeError):
            return False
    
    def get_text_files(self) -> List[str]:
        text_files = []
        for root, dirs, files in os.walk(self.root_dir):
            for file_name in files:
                file_path = os.path.join(root, file_name)
                try:
                    if os.path.getsize(file_path) <= self.max_file_size:
                        if self.is_text_file(file_path):
                            text_files.append(file_path)
                except OSError:
                    continue
        return text_files
    
    def scan_file(self, file_path: str) -> List[Dict[str, Any]]:
        file_results = []
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                content = f.read()
            
            for rule in self.rules:
                if 'compiled' not in rule:
                    continue
                
                matches = list(rule['compiled'].finditer(content))
                for match in matches:
                    matched_text = match.group()
                    start = match.start()
                    end = match.end()
                    
                    context_start = max(0, start - 30)
                    context_end = min(len(content), end + 30)
                    context = content[context_start:context_end]
                    context = re.sub(r'\n', ' ', context)
                    
                    file_results.append({
                        'file_path': file_path,
                        'rule_name': rule.get('name', 'Unknown'),
                        'rule_description': rule.get('description', ''),
                        'matched_text': matched_text,
                        'context': context,
                        'start_position': start,
                        'end_position': end
                    })
        except Exception as e:
            print(f"Error scanning file {file_path}: {e}")
        
        return file_results
    
    def scan(self) -> None:
        self.load_rules()
        text_files = self.get_text_files()
        total_files = len(text_files)
        print(f"Found {total_files} text files to scan.")
        print(f"Using {self.max_workers} threads for concurrent scanning.")
        print("-" * 60)
        
        completed = 0
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_file = {executor.submit(self.scan_file, file_path): file_path 
                             for file_path in text_files}
            
            for future in as_completed(future_to_file):
                file_path = future_to_file[future]
                try:
                    file_results = future.result()
                    if file_results:
                        with self.lock:
                            self.results.extend(file_results)
                            for result in file_results:
                                print(f"[HIT] {result['rule_name']}: {result['file_path']}")
                                print(f"      Matched: {result['matched_text']}")
                                print(f"      Context: {result['context']}")
                                print()
                except Exception as e:
                    print(f"Error processing {file_path}: {e}")
                
                completed += 1
                if completed % 10 == 0 or completed == total_files:
                    print(f"Progress: {completed}/{total_files} files scanned ({(completed/total_files)*100:.1f}%)")
    
    def save_results(self) -> None:
        output_data = {
            'summary': {
                'total_files_scanned': len(self.get_text_files()),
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
