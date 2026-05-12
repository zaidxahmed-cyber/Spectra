/**
 * Mock data for SPECTRA application demo
 */

import { Process, DashboardMetrics, ScanStatus } from "./types";

export const mockProcesses: Process[] = [
    {
        pid: 1234,
        name: "svchost.exe",
        cpuUsage: 2.5,
        memoryUsage: 45.2,
        suspicionScore: 15,
        status: "running",
        path: "C:\\Windows\\System32\\svchost.exe",
    },
    {
        pid: 5678,
        name: "chrome.exe",
        cpuUsage: 15.3,
        memoryUsage: 512.8,
        suspicionScore: 8,
        status: "running",
        path: "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
    },
    {
        pid: 9012,
        name: "powershell.exe",
        cpuUsage: 45.7,
        memoryUsage: 128.4,
        suspicionScore: 78,
        status: "running",
        path: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    },
    {
        pid: 3456,
        name: "explorer.exe",
        cpuUsage: 5.2,
        memoryUsage: 89.6,
        suspicionScore: 5,
        status: "running",
        path: "C:\\Windows\\explorer.exe",
    },
    {
        pid: 7890,
        name: "suspicious_proc.exe",
        cpuUsage: 89.3,
        memoryUsage: 256.7,
        suspicionScore: 95,
        status: "running",
        path: "C:\\Users\\Public\\Temp\\suspicious_proc.exe",
    },
    {
        pid: 2468,
        name: "notepad.exe",
        cpuUsage: 0.5,
        memoryUsage: 12.3,
        suspicionScore: 2,
        status: "running",
        path: "C:\\Windows\\System32\\notepad.exe",
    },
    {
        pid: 1357,
        name: "cmd.exe",
        cpuUsage: 1.2,
        memoryUsage: 8.5,
        suspicionScore: 25,
        status: "running",
        path: "C:\\Windows\\System32\\cmd.exe",
    },
    {
        pid: 8642,
        name: "malware_sample.exe",
        cpuUsage: 67.8,
        memoryUsage: 189.4,
        suspicionScore: 92,
        status: "running",
        path: "C:\\Temp\\malware_sample.exe",
    },
];

export const mockDashboardMetrics: DashboardMetrics = {
    suspiciousProcesses: 3,
    dumpsGenerated: 12,
    volatilityFindings: 8,
    lastScanTime: new Date(),
};

export const mockScanStatus: ScanStatus = {
    wmiScan: {
        label: "WMI Scan",
        percentage: 75,
        status: "running",
        message: "Scanning system processes...",
    },
    procDump: {
        label: "ProcDump",
        percentage: 45,
        status: "running",
        message: "Dumping suspicious process memory...",
    },
    volatilityAnalysis: {
        label: "Volatility Analysis",
        percentage: 20,
        status: "running",
        message: "Analyzing memory dumps...",
    },
};

/**
 * Generate random process data for demo purposes
 */
export function generateRandomProcess(): Process {
    const processNames = [
        "svchost.exe",
        "chrome.exe",
        "firefox.exe",
        "explorer.exe",
        "cmd.exe",
        "powershell.exe",
        "notepad.exe",
        "suspicious.exe",
    ];

    const randomName =
        processNames[Math.floor(Math.random() * processNames.length)];
    const isSuspicious = randomName.includes("suspicious") || Math.random() > 0.7;

    return {
        pid: Math.floor(Math.random() * 10000) + 1000,
        name: randomName,
        cpuUsage: Math.random() * 100,
        memoryUsage: Math.random() * 500,
        suspicionScore: isSuspicious
            ? Math.floor(Math.random() * 40) + 60
            : Math.floor(Math.random() * 30),
        status: "running",
        path: `C:\\Windows\\System32\\${randomName}`,
    };
}

/**
 * Get suspicion score color class
 */
export function getSuspicionScoreColor(score: number): string {
    if (score >= 80) return "text-error";
    if (score >= 50) return "text-warning";
    if (score >= 30) return "text-info";
    return "text-success";
}

/**
 * Get suspicion score background color class
 */
export function getSuspicionScoreBgColor(score: number): string {
    if (score >= 80) return "bg-error/10 text-error";
    if (score >= 50) return "bg-warning/10 text-warning";
    if (score >= 30) return "bg-info/10 text-info";
    return "bg-success/10 text-success";
}
