import { useState } from "react";
import { Process } from "@/lib/types";
import { getSuspicionScoreBgColor } from "@/lib/mockData";
import { Eye, Database, ArrowUpDown } from "lucide-react";
import { cn } from "@/lib/utils";

interface ProcessTableProps {
    processes: Process[];
    onViewProcess?: (process: Process) => void;
    onDumpMemory?: (process: Process) => void;
}

type SortField = "pid" | "name" | "cpuUsage" | "memoryUsage" | "suspicionScore";
type SortDirection = "asc" | "desc";

export default function ProcessTable({
    processes,
    onViewProcess,
    onDumpMemory,
}: ProcessTableProps) {
    const [sortField, setSortField] = useState<SortField>("suspicionScore");
    const [sortDirection, setSortDirection] = useState<SortDirection>("desc");

    const handleSort = (field: SortField) => {
        if (sortField === field) {
            setSortDirection(sortDirection === "asc" ? "desc" : "asc");
        } else {
            setSortField(field);
            setSortDirection("desc");
        }
    };

    const sortedProcesses = [...processes].sort((a, b) => {
        const aValue = a[sortField];
        const bValue = b[sortField];

        if (typeof aValue === "string" && typeof bValue === "string") {
            return sortDirection === "asc"
                ? aValue.localeCompare(bValue)
                : bValue.localeCompare(aValue);
        }

        if (typeof aValue === "number" && typeof bValue === "number") {
            return sortDirection === "asc" ? aValue - bValue : bValue - aValue;
        }

        return 0;
    });

    const SortIcon = ({ field }: { field: SortField }) => (
        <ArrowUpDown
            className={cn(
                "w-4 h-4 ml-1 inline-block transition-opacity",
                sortField === field ? "opacity-100" : "opacity-30"
            )}
        />
    );

    return (
        <div className="bg-card border border-border rounded-lg overflow-hidden">
            <div className="bg-muted px-6 py-4 border-b border-border">
                <h2 className="font-semibold text-foreground">Active Processes</h2>
                <p className="text-sm text-muted-foreground mt-1">
                    Real-time process monitoring and analysis
                </p>
            </div>
            <div className="overflow-x-auto">
                <table className="w-full text-sm">
                    <thead>
                        <tr className="border-b border-border bg-muted/50">
                            <th
                                className="px-6 py-3 text-left font-semibold text-foreground cursor-pointer hover:bg-muted/80 transition-colors"
                                onClick={() => handleSort("pid")}
                            >
                                PID <SortIcon field="pid" />
                            </th>
                            <th
                                className="px-6 py-3 text-left font-semibold text-foreground cursor-pointer hover:bg-muted/80 transition-colors"
                                onClick={() => handleSort("name")}
                            >
                                Process Name <SortIcon field="name" />
                            </th>
                            <th
                                className="px-6 py-3 text-left font-semibold text-foreground cursor-pointer hover:bg-muted/80 transition-colors"
                                onClick={() => handleSort("cpuUsage")}
                            >
                                CPU % <SortIcon field="cpuUsage" />
                            </th>
                            <th
                                className="px-6 py-3 text-left font-semibold text-foreground cursor-pointer hover:bg-muted/80 transition-colors"
                                onClick={() => handleSort("memoryUsage")}
                            >
                                Memory (MB) <SortIcon field="memoryUsage" />
                            </th>
                            <th
                                className="px-6 py-3 text-left font-semibold text-foreground cursor-pointer hover:bg-muted/80 transition-colors"
                                onClick={() => handleSort("suspicionScore")}
                            >
                                Suspicion Score <SortIcon field="suspicionScore" />
                            </th>
                            <th className="px-6 py-3 text-left font-semibold text-foreground">
                                Actions
                            </th>
                        </tr>
                    </thead>
                    <tbody>
                        {sortedProcesses.map((process) => (
                            <tr
                                key={process.pid}
                                className="border-b border-border hover:bg-muted/30 transition-colors"
                            >
                                <td className="px-6 py-3 font-mono text-foreground">
                                    {process.pid}
                                </td>
                                <td className="px-6 py-3 text-foreground font-medium">
                                    {process.name}
                                </td>
                                <td className="px-6 py-3 text-foreground">
                                    {process.cpuUsage.toFixed(1)}%
                                </td>
                                <td className="px-6 py-3 text-foreground">
                                    {process.memoryUsage.toFixed(1)} MB
                                </td>
                                <td className="px-6 py-3">
                                    <span
                                        className={cn(
                                            "inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-semibold",
                                            getSuspicionScoreBgColor(process.suspicionScore)
                                        )}
                                    >
                                        {process.suspicionScore}
                                    </span>
                                </td>
                                <td className="px-6 py-3">
                                    <div className="flex gap-2">
                                        <button
                                            onClick={() => onViewProcess?.(process)}
                                            className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-medium bg-primary/10 text-primary hover:bg-primary/20 rounded-md transition-colors"
                                            title="View Details"
                                        >
                                            <Eye className="w-3.5 h-3.5" />
                                            View
                                        </button>
                                        <button
                                            onClick={() => onDumpMemory?.(process)}
                                            className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-medium bg-info/10 text-info hover:bg-info/20 rounded-md transition-colors"
                                            title="Dump Memory"
                                        >
                                            <Database className="w-3.5 h-3.5" />
                                            Dump
                                        </button>
                                    </div>
                                </td>
                            </tr>
                        ))}
                    </tbody>
                </table>
            </div>
        </div>
    );
}
