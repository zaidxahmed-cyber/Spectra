import Layout from "@/components/Layout";
import { useState } from "react";
import {
  ChevronDown,
  TrendingUp,
  Shield,
  AlertTriangle,
  Activity,
} from "lucide-react";
import { cn } from "@/lib/utils";

interface StatCard {
  label: string;
  value: string;
  percentage: string;
  color: "success" | "info" | "warning" | "error";
  icon: React.ReactNode;
}

const statCards: StatCard[] = [
  {
    label: "Benign Programs (0.90%)",
    value: "0.96%",
    percentage: "0.96%",
    color: "success",
    icon: <Activity className="w-6 h-6" />,
  },
  {
    label: "Preencrypted (5.12%)",
    value: "83.3%",
    percentage: "83.3%",
    color: "info",
    icon: <Shield className="w-6 h-6" />,
  },
  {
    label: "Confidential (3.5%)",
    value: "14.6%",
    percentage: "14.6%",
    color: "warning",
    icon: <TrendingUp className="w-6 h-6" />,
  },
  {
    label: "Pre-Stage (1.3%)",
    value: "1.14%",
    percentage: "1.14%",
    color: "error",
    icon: <AlertTriangle className="w-6 h-6" />,
  },
];

const colorClasses = {
  success: "bg-success/10 border-success/30 text-success",
  info: "bg-info/10 border-info/30 text-info",
  warning: "bg-warning/10 border-warning/30 text-warning",
  error: "bg-error/10 border-error/30 text-error",
};

const progressBarColors = {
  success: "bg-success",
  info: "bg-info",
  warning: "bg-warning",
  error: "bg-error",
};

export default function Dashboard() {
  const [expandedAnalysis, setExpandedAnalysis] = useState(true);

  return (
    <Layout>
      <div className="space-y-8">
        {/* Header */}
        <div>
          <h1 className="text-4xl font-bold text-foreground mb-2">
            Early Stage Detection of Fileless Malware
          </h1>
          <p className="text-muted-foreground">
            Real-time monitoring and analysis of suspicious system behavior
          </p>
        </div>

        {/* Statistics Grid */}
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6">
          {statCards.map((card, index) => (
            <div
              key={index}
              className={cn(
                "rounded-lg border p-6 transition-all hover:shadow-lg",
                colorClasses[card.color]
              )}
            >
              <div className="flex items-start justify-between mb-4">
                <div>
                  <p className="text-sm font-medium opacity-80 mb-2">
                    {card.label}
                  </p>
                  <p className="text-3xl font-bold">{card.value}</p>
                </div>
                <div className="opacity-50">{card.icon}</div>
              </div>
              <div className="w-full bg-background rounded-full h-2">
                <div
                  className={cn(
                    "h-2 rounded-full transition-all",
                    progressBarColors[card.color]
                  )}
                  style={{
                    width: `${parseFloat(card.percentage)}%`,
                  }}
                />
              </div>
            </div>
          ))}
        </div>

        {/* SPECTRA Analysis Section */}
        <div className="space-y-6">
          <div
            className="flex items-center justify-between cursor-pointer group"
            onClick={() => setExpandedAnalysis(!expandedAnalysis)}
          >
            <h2 className="text-2xl font-bold text-foreground">SPECTRA</h2>
            <div className={cn("transition-transform", expandedAnalysis && "rotate-180")}>
              <ChevronDown className="w-6 h-6 text-muted-foreground group-hover:text-foreground" />
            </div>
          </div>

          {expandedAnalysis && (
            <div className="space-y-6">
              {/* Analysis Dropdown Section */}
              <div className="bg-card border border-border rounded-lg p-6">
                <details className="w-full">
                  <summary className="flex items-center justify-between cursor-pointer py-3 px-4 hover:bg-muted rounded-lg transition-colors">
                    <span className="font-semibold text-foreground">
                      Advanced Analysis System
                    </span>
                    <ChevronDown className="w-5 h-5 text-muted-foreground" />
                  </summary>
                  <div className="mt-4 pt-4 border-t border-border space-y-4">
                    <div className="space-y-2">
                      <p className="text-sm font-medium text-foreground">
                        System State
                      </p>
                      <p className="text-sm text-muted-foreground">
                        Currently monitoring 47 active processes with real-time
                        behavioral analysis enabled
                      </p>
                    </div>
                    <div className="space-y-2">
                      <p className="text-sm font-medium text-foreground">
                        Detection Engine
                      </p>
                      <p className="text-sm text-muted-foreground">
                        Machine learning model: v3.2.1 | Signature database:
                        Updated 2 hours ago
                      </p>
                    </div>
                  </div>
                </details>
              </div>

              {/* Analysis Details Section */}
              <div className="bg-card border border-border rounded-lg p-6">
                <h3 className="text-lg font-semibold text-foreground mb-6">
                  Analysis Details
                </h3>

                <div className="space-y-4">
                  {[
                    {
                      title: "Memory Injection Detection",
                      status: "Active",
                      statusColor: "text-success",
                      description: "Analyzing kernel memory for unauthorized injections",
                      progress: 92,
                    },
                    {
                      title: "Behavioral Pattern Matching",
                      status: "Processing",
                      statusColor: "text-info",
                      description: "Comparing process behavior against known malware patterns",
                      progress: 67,
                    },
                    {
                      title: "Registry Anomaly Detection",
                      status: "Active",
                      statusColor: "text-success",
                      description: "Monitoring system registry for suspicious modifications",
                      progress: 100,
                    },
                    {
                      title: "API Call Chain Analysis",
                      status: "Pending",
                      statusColor: "text-warning",
                      description: "Waiting for additional system data before analysis",
                      progress: 0,
                    },
                  ].map((item, index) => (
                    <div
                      key={index}
                      className="pb-4 border-b border-border last:border-0"
                    >
                      <div className="flex items-start justify-between mb-3">
                        <div className="flex-1">
                          <h4 className="font-medium text-foreground">
                            {item.title}
                          </h4>
                          <p className="text-sm text-muted-foreground mt-1">
                            {item.description}
                          </p>
                        </div>
                        <span
                          className={cn(
                            "text-xs font-semibold px-3 py-1 rounded-full",
                            item.statusColor
                          )}
                        >
                          {item.status}
                        </span>
                      </div>
                      {item.progress > 0 && (
                        <div className="w-full bg-muted rounded-full h-1.5">
                          <div
                            className="h-1.5 bg-gradient-to-r from-info to-success rounded-full transition-all"
                            style={{ width: `${item.progress}%` }}
                          />
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              </div>

              {/* Quick Stats */}
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div className="bg-muted/30 border border-border rounded-lg p-4">
                  <p className="text-sm text-muted-foreground mb-1">
                    Last Scan
                  </p>
                  <p className="text-lg font-semibold text-foreground">
                    2 minutes ago
                  </p>
                </div>
                <div className="bg-muted/30 border border-border rounded-lg p-4">
                  <p className="text-sm text-muted-foreground mb-1">
                    Threats Detected
                  </p>
                  <p className="text-lg font-semibold text-success">3</p>
                </div>
                <div className="bg-muted/30 border border-border rounded-lg p-4">
                  <p className="text-sm text-muted-foreground mb-1">Status</p>
                  <p className="text-lg font-semibold text-info">Protected</p>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </Layout>
  );
}
