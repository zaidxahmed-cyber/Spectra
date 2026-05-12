"""Final verification of all patches across all 5 modified files."""
checks = {
    'server/api_server.py': [
        ('stop_wmi_monitor()', 'Stop Scan stops WMI monitor'),
        ('_run_stop_dump_queue', 'Stop Scan ProcDump queue'),
        ('loaded_modules', 'Loaded modules in dump record'),
        ('_detect_process_architecture', 'Architecture detection'),
        ('_find_winpmem', 'WinPmem finder'),
        ('acquire-ram', 'WinPmem acquire endpoint'),
        ('winpmem-status', 'WinPmem status endpoint'),
        ('_normalize_to_binary_verdict', 'Binary verdict normalizer'),
    ],
    'client/pages/Monitoring.tsx': [
        ('scanActive', 'Scan active state'),
        ('displayFrozen', 'Frozen state'),
        ('frozenList', 'Frozen list state'),
        ('TickIcon', 'Tick icon component'),
        ('EmptyMark', 'Empty mark component'),
        ('Unusual Name', 'Unusual Name detail section'),
        ('High Resource Usage', 'High Resource detail section'),
        ('Unusual Network Activity', 'Unusual Network detail section'),
        ('unusualName', 'unusualName flag'),
    ],
    'client/pages/Features.tsx': [
        ('parent_child', 'Parent-Child category'),
        ('execution_path', 'Execution Path category'),
        ('registry_keys', 'Registry Keys category'),
        ('code_injection', 'Code Injection category'),
        ('process_hollowing', 'Process Hollowing category'),
        ('network_activity', 'Network Activity category'),
        ('buildExplanation', 'English explanation engine'),
        ('TickIcon', 'Tick icon in Features'),
        ('CrossIcon', 'Cross icon in Features'),
        ('rawValues', 'Raw values display'),
    ],
    'client/pages/ForensicsAgent.tsx': [
        ('winpmemStatus', 'WinPmem state'),
        ('winpmem-status', 'WinPmem status fetch'),
        ('acquire-ram', 'WinPmem acquire call'),
        ('MemoryImages to enable', 'Exact RAM error message'),
        ('Acquire Full RAM Image', 'Acquire button text'),
    ],
    'client/pages/VerdictAgent.tsx': [
        ('Benign | Malicious', 'Binary verdict schema in prompt'),
        ('Hard binary verdict enforcement', 'Binary parse enforcement'),
        ('MALICIOUS', 'Malicious keyword in threatStyles'),
        ('BENIGN', 'Benign keyword in threatStyles'),
        ('obj.verdict =', 'Verdict normalization'),
    ],
}

all_ok = True
for filepath, checks_list in checks.items():
    with open(filepath, 'rb') as f:
        content = f.read().decode('utf-8')
    for search, desc in checks_list:
        fname = filepath.split('/')[-1]
        if search in content:
            print(f'  [OK] {fname}: {desc}')
        else:
            print(f'  [MISSING] {fname}: {desc}')
            all_ok = False

print()
print('ALL CHECKS PASSED' if all_ok else 'SOME CHECKS FAILED')
