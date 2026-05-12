/**
 * Custom React Hook for Scan Engine State Management
 * Manages WebSocket connection and backend API integration
 */

import { useState, useEffect, useCallback, useRef } from 'react';
import { io, Socket } from 'socket.io-client';
import { scanAPI, processAPI, API_BASE_URL } from '@/lib/api';
import { Process, DashboardMetrics, ScanStatus, ActivityLogEntry } from '@/lib/types';

const WS_URL = import.meta.env.VITE_WS_URL || API_BASE_URL;

export function useScanEngine() {
    const [isScanning, setIsScanning] = useState(false);
    const [processes, setProcesses] = useState<Process[]>([]);
    const [metrics, setMetrics] = useState<DashboardMetrics>({
        suspiciousProcesses: 0,
        dumpsGenerated: 0,
        volatilityFindings: 0,
        lastScanTime: null,
    });
    const [scanStatus, setScanStatus] = useState<ScanStatus>({
        wmiScan: { label: 'WMI Scan', percentage: 0, status: 'idle', message: '' },
        procDump: { label: 'ProcDump', percentage: 0, status: 'idle', message: '' },
        volatilityAnalysis: { label: 'Volatility Analysis', percentage: 0, status: 'idle', message: '' },
    });
    const [activityLog, setActivityLog] = useState<ActivityLogEntry[]>([]);
    const [isConnected, setIsConnected] = useState(false);
    const [error, setError] = useState<string | null>(null);

    const socketRef = useRef<Socket | null>(null);

    // Initialize WebSocket connection
    useEffect(() => {
        const socket = io(WS_URL, {
            transports: ['websocket', 'polling'],
            reconnectionAttempts: 5,
            reconnectionDelay: 1000,
        });

        socketRef.current = socket;

        // Connection events
        socket.on('connect', () => {
            console.log('Connected to SPECTRA backend');
            setIsConnected(true);
            setError(null);
        });

        socket.on('disconnect', () => {
            console.log('Disconnected from backend');
            setIsConnected(false);
        });

        socket.on('connect_error', (err) => {
            console.error('Connection error:', err);
            setError('Failed to connect to backend');
            setIsConnected(false);
        });

        // Scan events
        socket.on('scan_started', (data: { iteration: number }) => {
            console.log('Scan started:', data);
            setIsScanning(true);
            setActivityLog((prev) => [{
                timestamp: new Date().toLocaleTimeString(),
                message: `Scan iteration ${data.iteration} started`,
                type: 'info',
            }, ...prev]);
        });

        socket.on('scan_complete', (data: { iteration: number; metrics: any }) => {
            console.log('Scan complete:', data);
            setIsScanning(false);
            setActivityLog((prev) => [{
                timestamp: new Date().toLocaleTimeString(),
                message: `Scan iteration ${data.iteration} completed`,
                type: 'success',
            }, ...prev]);
        });

        // Process events
        socket.on('process_collected', (proc: Process) => {
            setProcesses((prev) => {
                const exists = prev.find(p => p.pid === proc.pid);
                if (exists) return prev;
                return [...prev, proc];
            });
        });

        socket.on('analysis_complete', (data: { pid: number; name: string; label: "benign" | "suspicious"; score: number }) => {
            setProcesses((prev) => prev.map(p =>
                p.pid === data.pid
                    ? { ...p, suspicionScore: data.score, label: data.label }
                    : p
            ));
        });

        // Progress events
        socket.on('progress_update', (progress: any) => {
            setScanStatus({
                wmiScan: progress.wmi_scan || scanStatus.wmiScan,
                procDump: progress.proc_dump || scanStatus.procDump,
                volatilityAnalysis: progress.volatility_analysis || scanStatus.volatilityAnalysis,
            });
        });

        // Metrics events
        socket.on('metrics_update', (newMetrics: any) => {
            setMetrics({
                suspiciousProcesses: newMetrics.suspicious || 0,
                dumpsGenerated: newMetrics.dumps_success || 0,
                volatilityFindings: newMetrics.dumps_taken || 0,
                lastScanTime: new Date(),
            });
        });

        // Activity log events
        socket.on('activity_log', (entry: ActivityLogEntry) => {
            setActivityLog((prev) => [entry, ...prev].slice(0, 100));
        });

        // Cleanup on unmount
        return () => {
            socket.disconnect();
        };
    }, []);

    // Start scan
    const startScan = useCallback(async () => {
        try {
            setError(null);
            setProcesses([]); // Clear previous processes
            const response = await scanAPI.start();
            console.log('Scan started:', response);
        } catch (err: any) {
            console.error('Failed to start scan:', err);
            setError(err.message || 'Failed to start scan');
            setActivityLog((prev) => [{
                timestamp: new Date().toLocaleTimeString(),
                message: `Error starting scan: ${err.message}`,
                type: 'error',
            }, ...prev]);
        }
    }, []);

    // Stop scan
    const stopScan = useCallback(async () => {
        try {
            setError(null);
            const response = await scanAPI.stop();
            console.log('Scan stopped:', response);
        } catch (err: any) {
            console.error('Failed to stop scan:', err);
            setError(err.message || 'Failed to stop scan');
        }
    }, []);

    // Fetch current status
    const fetchStatus = useCallback(async () => {
        try {
            const status = await scanAPI.getStatus();
            setIsScanning(status.isRunning);
            setMetrics({
                suspiciousProcesses: status.metrics.suspicious || 0,
                dumpsGenerated: status.metrics.dumps_success || 0,
                volatilityFindings: status.metrics.dumps_taken || 0,
                lastScanTime: status.lastScanTime ? new Date(status.lastScanTime) : null,
            });
            setScanStatus({
                wmiScan: status.progress.wmi_scan || scanStatus.wmiScan,
                procDump: status.progress.proc_dump || scanStatus.procDump,
                volatilityAnalysis: status.progress.volatility_analysis || scanStatus.volatilityAnalysis,
            });
        } catch (err: any) {
            console.error('Failed to fetch status:', err);
        }
    }, []);

    // Fetch processes
    const fetchProcesses = useCallback(async () => {
        try {
            const response = await processAPI.getAll();
            setProcesses(response.processes);
        } catch (err: any) {
            console.error('Failed to fetch processes:', err);
        }
    }, []);

    // Fetch status on mount
    useEffect(() => {
        fetchStatus();
        fetchProcesses();
    }, [fetchStatus, fetchProcesses]);

    return {
        isScanning,
        processes,
        metrics,
        scanStatus,
        activityLog,
        isConnected,
        error,
        startScan,
        stopScan,
        fetchStatus,
        fetchProcesses,
    };
}
