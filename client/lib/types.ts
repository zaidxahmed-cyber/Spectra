/**
 * TypeScript interfaces for SPECTRA application
 */

export interface Process {
  pid: number;
  name: string;
  cpuUsage: number; // percentage
  memoryUsage: number; // MB
  suspicionScore: number; // 0-100
  status: "running" | "suspended" | "terminated";
  path: string;
  label?: "benign" | "suspicious";
  ppid?: number;
  createTime?: number;
}

export interface DashboardMetrics {
  suspiciousProcesses: number;
  dumpsGenerated: number;
  volatilityFindings: number;
  lastScanTime: Date | null;
}

export type ProgressStatus = "idle" | "running" | "complete" | "error";

export interface ProgressItem {
  label: string;
  percentage: number;
  status: ProgressStatus;
  message?: string;
}

export interface ScanStatus {
  wmiScan: ProgressItem;
  procDump: ProgressItem;
  volatilityAnalysis: ProgressItem;
}

export interface ActivityLogEntry {
  timestamp: string;
  message: string;
  type: "info" | "warning" | "error" | "success";
}

export interface DashboardCardProps {
  title: string;
  value: string | number;
  icon: React.ReactNode;
  trend?: {
    value: number;
    isPositive: boolean;
  };
  colorVariant?: "default" | "success" | "warning" | "error" | "info";
}
