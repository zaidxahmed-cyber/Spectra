import { ScanStatus, ProgressStatus } from "@/lib/types";
import { cn } from "@/lib/utils";
import {
    CheckCircle2,
    Loader2,
    AlertCircle,
    Circle,
    Activity,
} from "lucide-react";

interface ProgressPanelProps {
    scanStatus: ScanStatus;
}

export default function ProgressPanel({ scanStatus }: ProgressPanelProps) {
    const getStatusIcon = (status: ProgressStatus) => {
        switch (status) {
            case "complete":
                return <CheckCircle2 className="w-5 h-5 text-success" />;
            case "running":
                return <Loader2 className="w-5 h-5 text-primary animate-spin" />;
            case "error":
                return <AlertCircle className="w-5 h-5 text-error" />;
            case "idle":
            default:
                return <Circle className="w-5 h-5 text-muted-foreground" />;
        }
    };

    const getStatusColor = (status: ProgressStatus) => {
        switch (status) {
            case "complete":
                return "bg-success";
            case "running":
                return "bg-primary";
            case "error":
                return "bg-error";
            case "idle":
            default:
                return "bg-muted";
        }
    };

    const getStatusText = (status: ProgressStatus) => {
        switch (status) {
            case "complete":
                return "Complete";
            case "running":
                return "Running";
            case "error":
                return "Error";
            case "idle":
            default:
                return "Idle";
        }
    };

    const progressItems = [
        scanStatus.wmiScan,
        scanStatus.procDump,
        scanStatus.volatilityAnalysis,
    ];

    return (
        <div className="bg-card border border-border rounded-lg overflow-hidden">
            <div className="bg-muted px-6 py-4 border-b border-border flex items-center gap-2">
                <Activity className="w-5 h-5 text-primary" />
                <h2 className="font-semibold text-foreground">Scan Progress</h2>
            </div>
            <div className="p-6 space-y-6">
                {progressItems.map((item, index) => (
                    <div key={index} className="space-y-2">
                        <div className="flex items-center justify-between">
                            <div className="flex items-center gap-3">
                                {getStatusIcon(item.status)}
                                <div>
                                    <p className="font-medium text-foreground">{item.label}</p>
                                    {item.message && (
                                        <p className="text-xs text-muted-foreground mt-0.5">
                                            {item.message}
                                        </p>
                                    )}
                                </div>
                            </div>
                            <div className="flex items-center gap-3">
                                <span className="text-sm font-semibold text-foreground">
                                    {item.percentage}%
                                </span>
                                <span
                                    className={cn(
                                        "text-xs font-medium px-2 py-1 rounded-full",
                                        item.status === "complete" && "bg-success/10 text-success",
                                        item.status === "running" && "bg-primary/10 text-primary",
                                        item.status === "error" && "bg-error/10 text-error",
                                        item.status === "idle" && "bg-muted text-muted-foreground"
                                    )}
                                >
                                    {getStatusText(item.status)}
                                </span>
                            </div>
                        </div>
                        <div className="w-full bg-muted rounded-full h-2 overflow-hidden">
                            <div
                                className={cn(
                                    "h-full transition-all duration-500 ease-out rounded-full",
                                    getStatusColor(item.status)
                                )}
                                style={{ width: `${item.percentage}%` }}
                            />
                        </div>
                    </div>
                ))}
            </div>
        </div>
    );
}
