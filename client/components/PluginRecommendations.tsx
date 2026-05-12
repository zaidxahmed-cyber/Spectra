import React, { useState, useEffect } from "react";
import { useToast } from "@/hooks/use-toast";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import {
  Play,
  AlertTriangle,
  CheckCircle2,
  Loader2,
  Zap,
  Info,
  ChevronDown,
  ChevronUp,
} from "lucide-react";

interface RecommendedPlugin {
  priority: number;
  plugin_name: string;
  why_run_it: string;
  target_parameters?: string[];
  expected_findings?: string;
  hypothesis_tested?: string;
  next_action?: string;
  detection_score?: number;
}

interface AnalysisSummary {
  indicators: Array<{
    type: string;
    description: string;
    severity: "low" | "medium" | "high" | "critical";
  }>;
  threat_assessment: string;
  investigation_direction: string;
}

interface PluginRecommendationsProps {
  pid?: number;
  processName?: string;
  onPluginExecute?: (plugin: string, pid: number) => void;
}

export const PluginRecommendations: React.FC<PluginRecommendationsProps> = ({
  pid,
  processName = "Unknown Process",
  onPluginExecute,
}) => {
  const [recommendations, setRecommendations] = useState<RecommendedPlugin[]>(
    []
  );
  const [analysisSummary, setAnalysisSummary] = useState<AnalysisSummary | null>(
    null
  );
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [expandedPlugin, setExpandedPlugin] = useState<string | null>(null);
  const [executingPlugin, setExecutingPlugin] = useState<string | null>(null);
  const [selectedPlugin, setSelectedPlugin] = useState<RecommendedPlugin | null>(
    null
  );
  const [showExecuteDialog, setShowExecuteDialog] = useState(false);
  const [additionalArgs, setAdditionalArgs] = useState("");
  const [memoryImage, setMemoryImage] = useState("");
  const { toast } = useToast();

  useEffect(() => {
    if (pid) {
      fetchRecommendations();
      fetchMemoryImageStatus();
    }
  }, [pid]);

  const fetchRecommendations = async () => {
    try {
      setLoading(true);
      setError(null);
      const response = await fetch("/api/volatility/recommend", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ pid }),
      });

      if (!response.ok) {
        throw new Error(`Failed to get recommendations: ${response.statusText}`);
      }

      const data = await response.json();
      setRecommendations(data.recommended_plugins || []);
      setAnalysisSummary(data.analysis_summary);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unknown error");
      toast({
        variant: "destructive",
        title: "Error",
        description:
          err instanceof Error ? err.message : "Failed to fetch recommendations",
      });
    } finally {
      setLoading(false);
    }
  };

  const fetchMemoryImageStatus = async () => {
    try {
      const response = await fetch("/api/memory-image/status");
      if (response.ok) {
        const data = await response.json();
        setMemoryImage(data.current_image || data.available_images?.[0]?.path || "");
      }
    } catch (err) {
      console.error("Failed to fetch memory image status:", err);
    }
  };

  const handleExecutePlugin = async (plugin: RecommendedPlugin) => {
    if (!memoryImage) {
      toast({
        variant: "destructive",
        title: "No Memory Image",
        description:
          "Memory image not found. Please acquire a memory dump first.",
      });
      return;
    }

    setSelectedPlugin(plugin);
    setShowExecuteDialog(true);
  };

  const confirmExecutePlugin = async () => {
    if (!selectedPlugin || !memoryImage) return;

    try {
      setExecutingPlugin(selectedPlugin.plugin_name);
      const response = await fetch("/api/volatility/execute", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          plugin_name: selectedPlugin.plugin_name,
          pid: pid,
          memory_image: memoryImage,
          additional_args: additionalArgs,
        }),
      });

      if (!response.ok) {
        throw new Error(`Plugin execution failed: ${response.statusText}`);
      }

      const data = await response.json();
      toast({
        title: "Plugin Executed",
        description: `${selectedPlugin.plugin_name} completed with status: ${data.status}`,
      });
    } catch (err) {
      toast({
        variant: "destructive",
        title: "Execution Error",
        description: err instanceof Error ? err.message : "Plugin execution failed",
      });
    } finally {
      setExecutingPlugin(null);
      setShowExecuteDialog(false);
      setAdditionalArgs("");
      setSelectedPlugin(null);
    }
  };

  const getSeverityColor = (severity: string) => {
    switch (severity) {
      case "critical":
        return "text-red-600 bg-red-50";
      case "high":
        return "text-orange-600 bg-orange-50";
      case "medium":
        return "text-yellow-600 bg-yellow-50";
      case "low":
        return "text-blue-600 bg-blue-50";
      default:
        return "text-gray-600 bg-gray-50";
    }
  };

  const getSeverityIcon = (severity: string) => {
    switch (severity) {
      case "critical":
      case "high":
        return <AlertTriangle className="h-4 w-4" />;
      case "medium":
        return <Zap className="h-4 w-4" />;
      default:
        return <Info className="h-4 w-4" />;
    }
  };

  if (!pid) {
    return (
      <Card className="p-6">
        <p className="text-muted-foreground">
          Select a process to view plugin recommendations
        </p>
      </Card>
    );
  }

  return (
    <Card className="bg-white border border-orange-200">
      {/* Header */}
      <div className="border-b bg-gradient-to-r from-orange-50 to-red-50 p-4">
        <h3 className="font-bold text-lg text-gray-900">
          Volatility 3 Plugin Recommendations
        </h3>
        <p className="text-sm text-gray-600">
          {processName} (PID: {pid})
        </p>
      </div>

      {/* Content */}
      <div className="p-4 space-y-4">
        {/* Analysis Summary */}
        {analysisSummary && (
          <div className="border border-orange-200 rounded-lg p-4 bg-orange-50">
            <h4 className="font-semibold text-orange-900 mb-3">
              Threat Assessment Summary
            </h4>

            {/* Indicators */}
            <div className="space-y-2 mb-4">
              <h5 className="text-sm font-medium text-orange-800">Detected Indicators:</h5>
              <div className="space-y-2">
                {analysisSummary.indicators?.map((indicator, idx) => (
                  <div key={idx} className={`flex gap-2 p-2 rounded ${getSeverityColor(indicator.severity)}`}>
                    {getSeverityIcon(indicator.severity)}
                    <div>
                      <p className="font-medium text-sm">{indicator.type}</p>
                      <p className="text-xs">{indicator.description}</p>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {/* Threat & Direction */}
            {analysisSummary.threat_assessment && (
              <div className="mb-2">
                <p className="text-sm">
                  <span className="font-semibold text-orange-900">Assessment:</span>
                  {analysisSummary.threat_assessment}
                </p>
              </div>
            )}
            {analysisSummary.investigation_direction && (
              <p className="text-sm">
                <span className="font-semibold text-orange-900">Direction:</span>
                {analysisSummary.investigation_direction}
              </p>
            )}
          </div>
        )}

        {/* Error State */}
        {error && (
          <div className="border border-red-200 bg-red-50 p-3 rounded text-sm text-red-700">
            {error}
          </div>
        )}

        {/* Loading State */}
        {loading && (
          <div className="flex items-center justify-center py-8">
            <Loader2 className="h-6 w-6 text-orange-600 animate-spin" />
            <span className="ml-2 text-gray-600">Analyzing process...</span>
          </div>
        )}

        {/* Recommendations List */}
        {!loading && recommendations.length > 0 && (
          <div className="space-y-2">
            <h4 className="font-semibold text-gray-900 mb-3">
              Recommended Plugins ({recommendations.length})
            </h4>
            {recommendations.map((plugin, idx) => (
              <Card
                key={plugin.plugin_name}
                className="border border-gray-200 hover:border-orange-400 transition-colors"
              >
                <div
                  className="p-3 flex items-start justify-between cursor-pointer hover:bg-gray-50"
                  onClick={() =>
                    setExpandedPlugin(
                      expandedPlugin === plugin.plugin_name
                        ? null
                        : plugin.plugin_name
                    )
                  }
                >
                  <div className="flex-1">
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-bold text-orange-600 bg-orange-100 px-2 py-1 rounded">
                        #{plugin.priority}
                      </span>
                      <p className="font-mono font-semibold text-gray-900">
                        {plugin.plugin_name}
                      </p>
                      {plugin.detection_score && plugin.detection_score > 70 && (
                        <CheckCircle2 className="h-4 w-4 text-green-600" />
                      )}
                    </div>
                    <p className="text-sm text-gray-600 mt-1">
                      {plugin.why_run_it}
                    </p>
                  </div>
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={(e) => {
                      e.stopPropagation();
                      handleExecutePlugin(plugin);
                    }}
                    disabled={executingPlugin === plugin.plugin_name}
                    className="ml-2 border-orange-300 text-orange-600 hover:bg-orange-50"
                  >
                    {executingPlugin === plugin.plugin_name ? (
                      <>
                        <Loader2 className="h-3 w-3 mr-1 animate-spin" />
                        Running
                      </>
                    ) : (
                      <>
                        <Play className="h-3 w-3 mr-1" />
                        Run
                      </>
                    )}
                  </Button>
                </div>

                {expandedPlugin === plugin.plugin_name && (
                  <div className="border-t bg-gray-50 p-3 space-y-2 text-sm">
                    {plugin.target_parameters && plugin.target_parameters.length > 0 && (
                      <div>
                        <p className="font-semibold text-gray-700">Parameters:</p>
                        <ul className="list-disc list-inside text-gray-600 ml-2">
                          {plugin.target_parameters.map((param, idx) => (
                            <li key={idx}>{param}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                    {plugin.expected_findings && (
                      <div>
                        <p className="font-semibold text-gray-700">Expected Findings:</p>
                        <p className="text-gray-600 ml-2">{plugin.expected_findings}</p>
                      </div>
                    )}
                    {plugin.hypothesis_tested && (
                      <div>
                        <p className="font-semibold text-gray-700">Hypothesis:</p>
                        <p className="text-gray-600 ml-2">{plugin.hypothesis_tested}</p>
                      </div>
                    )}
                    {plugin.next_action && (
                      <div>
                        <p className="font-semibold text-gray-700">Next Action:</p>
                        <p className="text-gray-600 ml-2">{plugin.next_action}</p>
                      </div>
                    )}
                  </div>
                )}
              </Card>
            ))}
          </div>
        )}

        {!loading && recommendations.length === 0 && !error && (
          <div className="text-center py-6 text-gray-500">
            <p>No suspicious indicators detected for this process.</p>
            <p className="text-xs mt-2">Plugins available but no specific recommendations.</p>
          </div>
        )}

        {/* Memory Image Status */}
        <div className="border-t pt-3 text-xs text-gray-600">
          <p>
            Memory Image:{" "}
            <span className={memoryImage ? "text-green-600 font-semibold" : "text-red-600"}>
              {memoryImage ? `${memoryImage}` : "Not loaded"}
            </span>
          </p>
        </div>
      </div>

      {/* Execute Dialog */}
      <AlertDialog open={showExecuteDialog} onOpenChange={setShowExecuteDialog}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              Execute Volatility Plugin: {selectedPlugin?.plugin_name}
            </AlertDialogTitle>
            <AlertDialogDescription>
              <div className="space-y-3 mt-4">
                <p>{selectedPlugin?.why_run_it}</p>
                <div>
                  <label className="text-sm font-medium text-gray-700">
                    Additional Arguments (Optional):
                  </label>
                  <input
                    type="text"
                    value={additionalArgs}
                    onChange={(e) => setAdditionalArgs(e.target.value)}
                    placeholder="e.g., --verbose, --dump"
                    className="w-full px-2 py-1 mt-1 border border-gray-300 rounded text-sm"
                  />
                </div>
                <p className="text-xs text-gray-500">
                  This will execute {selectedPlugin?.plugin_name} against the memory
                  image and stream results to the terminal.
                </p>
              </div>
            </AlertDialogDescription>
          </AlertDialogHeader>
          <div className="flex gap-2 justify-end">
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              onClick={confirmExecutePlugin}
              className="bg-orange-600 text-white hover:bg-orange-700"
            >
              Execute Plugin
            </AlertDialogAction>
          </div>
        </AlertDialogContent>
      </AlertDialog>
    </Card>
  );
};

export default PluginRecommendations;
