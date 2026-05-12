import { cn } from "@/lib/utils";
import { DashboardCardProps } from "@/lib/types";
import { TrendingUp, TrendingDown } from "lucide-react";

export default function DashboardCard({
    title,
    value,
    icon,
    trend,
    colorVariant = "default",
}: DashboardCardProps) {
    const variantClasses = {
        default: "border-border",
        success: "border-success/20 bg-success/5",
        warning: "border-warning/20 bg-warning/5",
        error: "border-error/20 bg-error/5",
        info: "border-info/20 bg-info/5",
    };

    return (
        <div
            className={cn(
                "bg-card border rounded-lg p-6 transition-all duration-200 hover:shadow-lg hover:scale-[1.02]",
                variantClasses[colorVariant]
            )}
        >
            <div className="flex items-start justify-between">
                <div className="flex-1">
                    <p className="text-sm font-medium text-muted-foreground mb-1">
                        {title}
                    </p>
                    <h3 className="text-3xl font-bold text-foreground mb-2">{value}</h3>
                    {trend && (
                        <div
                            className={cn(
                                "flex items-center gap-1 text-sm font-medium",
                                trend.isPositive ? "text-success" : "text-error"
                            )}
                        >
                            {trend.isPositive ? (
                                <TrendingUp className="w-4 h-4" />
                            ) : (
                                <TrendingDown className="w-4 h-4" />
                            )}
                            <span>{Math.abs(trend.value)}%</span>
                        </div>
                    )}
                </div>
                <div className="text-primary opacity-80">{icon}</div>
            </div>
        </div>
    );
}
