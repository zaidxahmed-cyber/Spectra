import Layout from "@/components/Layout";
import { useState } from "react";
import { PlayCircle, StopCircle, Download } from "lucide-react";
import { cn } from "@/lib/utils";

interface Process {
  pid: string;
  name: string;
  path: string;
}

interface ActivityLogEntry {
  timestamp: string;
  message: string;
  type: "info" | "warning" | "error" | "success";
}

export default function Dashboard() {
  const [isRunning, setIsRunning] = useState(false);
  const [iteration, setIteration] = useState(1);
  const [processes, setProcesses] = useState<Process[]>([
    { pid: "2048", name: "explorer.exe", path: "C:\\Windows\\explorer.exe" },
    { pid: "1524", name: "dwm.exe", path: "C:\\Windows\\System32\\dwm.exe" },
    {
      pid: "3892",
      name: "SearchIndexer.exe",
      path: "C:\\Windows\\System32\\SearchIndexer.exe",
    },
  ]);

  const [stats, setStats] = useState({
    iteration: 1,
    processes: 3,
    dumps: 5,
    successful: 8,
    failed: 0,
    legitimate: 10,
    suspicious: 0,
  });

  const [activityLog, setActivityLog] = useState<ActivityLogEntry[]>([
    { timestamp: "14:23:45", message: "Scan initiated", type: "info" },
    { timestamp: "14:23:46", message: "Memory dump successful", type: "success" },
    { timestamp: "14:23:48", message: "3 processes identified", type: "info" },
    { timestamp: "14:23:49", message: "Analysis complete", type: "success" },
  ]);

  const handleStart = () => {
    setIsRunning(true);
    setIteration((prev) => prev + 1);
    setActivityLog((prev) => [
      { timestamp: new Date().toLocaleTimeString(), message: "Scan initiated", type: "info" },
      ...prev,
    ]);
  };

  const handleStop = () => {
    setIsRunning(false);
    setActivityLog((prev) => [
      { timestamp: new Date().toLocaleTimeString(), message: "Scan stopped", type: "warning" },
      ...prev,
    ]);
  };

  const handleExportSummary = () => {
    setActivityLog((prev) => [
      { timestamp: new Date().toLocaleTimeString(), message: "Summary exported", type: "success" },
      ...prev,
    ]);
  };

  const getActivityLogColor = (type: string) => {
    switch (type) {
      case "success":
        return "text-success";
      case "error":
        return "text-error";
      case "warning":
        return "text-warning";
      case "info":
      default:
        return "text-info";
    }
  };

  return (
    <Layout>
      <div className="space-y-6">
        {/* Header with Title */}
        <div>
          <h1 className="text-3xl font-bold text-foreground">SPECTRA</h1>
        </div>

        {/* Control Buttons */}
        <div className="flex gap-3 flex-wrap">
          <button
            onClick={handleStart}
            disabled={isRunning}
            className={cn(
              "inline-flex items-center gap-2 px-6 py-2 rounded-lg font-medium transition-colors",
              isRunning
                ? "bg-muted text-muted-foreground cursor-not-allowed"
                : "bg-success text-white hover:bg-success/90"
            )}
          >
            <PlayCircle className="w-4 h-4" />
            Start
          </button>
          <button
            onClick={handleStop}
            disabled={!isRunning}
            className={cn(
              "inline-flex items-center gap-2 px-6 py-2 rounded-lg font-medium transition-colors",
              !isRunning
                ? "bg-muted text-muted-foreground cursor-not-allowed"
                : "bg-error text-white hover:bg-error/90"
            )}
          >
            <StopCircle className="w-4 h-4" />
            Stop
          </button>
          <button
            onClick={handleExportSummary}
            className="inline-flex items-center gap-2 px-6 py-2 rounded-lg font-medium bg-primary text-primary-foreground hover:bg-primary/90 transition-colors"
          >
            <Download className="w-4 h-4" />
            Export Summary
          </button>
        </div>

        {/* Statistics Bar */}
        <div className="bg-sidebar text-sidebar-foreground border border-sidebar-border rounded-lg overflow-x-auto">
          <div className="flex divide-x divide-sidebar-border min-w-max">
            <div className="px-6 py-3 flex items-center gap-2">
              <span className="text-sm">Iteration:</span>
              <span className="font-semibold">{stats.iteration}</span>
            </div>
            <div className="px-6 py-3 flex items-center gap-2">
              <span className="text-sm">Processes:</span>
              <span className="font-semibold">{stats.processes}</span>
            </div>
            <div className="px-6 py-3 flex items-center gap-2">
              <span className="text-sm">Dumps:</span>
              <span className="font-semibold">{stats.dumps}</span>
            </div>
            <div className="px-6 py-3 flex items-center gap-2">
              <span className="text-sm">Successful:</span>
              <span className="font-semibold text-success">{stats.successful}</span>
            </div>
            <div className="px-6 py-3 flex items-center gap-2">
              <span className="text-sm">Failed:</span>
              <span className="font-semibold text-error">{stats.failed}</span>
            </div>
            <div className="px-6 py-3 flex items-center gap-2">
              <span className="text-sm">Legitimate:</span>
              <span className="font-semibold">{stats.legitimate}</span>
            </div>
            <div className="px-6 py-3 flex items-center gap-2">
              <span className="text-sm">Suspicious:</span>
              <span className="font-semibold text-warning">{stats.suspicious}</span>
            </div>
          </div>
        </div>

        {/* Main Content Grid */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {/* Processes Section */}
          <div className="lg:col-span-2">
            <div className="bg-card border border-border rounded-lg overflow-hidden">
              <div className="bg-muted px-6 py-4 border-b border-border">
                <h2 className="font-semibold text-foreground">
                  Processes (collected)
                </h2>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="border-b border-border bg-muted/50">
                      <th className="px-6 py-3 text-left font-semibold text-foreground">
                        PID
                      </th>
                      <th className="px-6 py-3 text-left font-semibold text-foreground">
                        Name
                      </th>
                      <th className="px-6 py-3 text-left font-semibold text-foreground">
                        Path
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {processes.map((process, index) => (
                      <tr
                        key={index}
                        className="border-b border-border hover:bg-muted/30 transition-colors"
                      >
                        <td className="px-6 py-3 font-mono text-foreground">
                          {process.pid}
                        </td>
                        <td className="px-6 py-3 text-foreground font-medium">
                          {process.name}
                        </td>
                        <td className="px-6 py-3 text-muted-foreground">
                          {process.path}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>

          {/* Activity Log Section */}
          <div className="bg-card border border-border rounded-lg overflow-hidden flex flex-col">
            <div className="bg-muted px-6 py-4 border-b border-border">
              <h2 className="font-semibold text-foreground">Activity Log</h2>
            </div>
            <div className="flex-1 overflow-y-auto">
              <div className="divide-y divide-border">
                {activityLog.map((entry, index) => (
                  <div key={index} className="px-6 py-3 hover:bg-muted/30 transition-colors">
                    <div className="flex gap-2 text-xs mb-1">
                      <span className="font-mono text-muted-foreground">
                        {entry.timestamp}
                      </span>
                    </div>
                    <p className={cn("text-sm", getActivityLogColor(entry.type))}>
                      {entry.message}
                    </p>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      </div>
    </Layout>
  );
}
