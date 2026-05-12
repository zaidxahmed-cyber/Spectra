import React, { useState, useEffect, useRef } from "react";
import { useToast } from "@/hooks/use-toast";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import {
  Copy,
  Download,
  Trash2,
  ChevronDown,
  ChevronUp,
  Maximize2,
  Minimize2,
} from "lucide-react";
import { io, Socket } from "socket.io-client";

interface TerminalLine {
  id: string;
  content: string;
  timestamp: string;
  type: "output" | "error" | "info" | "success";
  plugin?: string;
  pid?: number;
}

interface TerminalPanelProps {
  title?: string;
  collapsible?: boolean;
  maxHeight?: string;
}

export const TerminalPanel: React.FC<TerminalPanelProps> = ({
  title = "Volatility Analysis Terminal",
  collapsible = true,
  maxHeight = "400px",
}) => {
  const [lines, setLines] = useState<TerminalLine[]>([]);
  const [isCollapsed, setIsCollapsed] = useState(false);
  const [isExpanded, setIsExpanded] = useState(false);
  const [isConnected, setIsConnected] = useState(false);
  const terminalRef = useRef<HTMLDivElement>(null);
  const socketRef = useRef<Socket | null>(null);
  const { toast } = useToast();

  // Initialize WebSocket connection
  useEffect(() => {
    const socket = io(window.location.origin, {
      reconnection: true,
      reconnectionDelay: 1000,
      reconnectionAttempts: 5,
    });

    socket.on("connect", () => {
      setIsConnected(true);
      addLine("Connected to Volatility execution server", "success");
    });

    socket.on("disconnect", () => {
      setIsConnected(false);
      addLine("Lost connection to server", "error");
    });

    socket.on("terminal_output", (data) => {
      addLine(data.line, "output", data.plugin, data.pid);
    });

    socket.on("memory_image_ready", (data) => {
      addLine(
        `Memory image ready: ${data.path} (${data.size_mb} MB)`,
        "success"
      );
    });

    socketRef.current = socket;

    return () => {
      socket.disconnect();
    };
  }, []);

  // Auto-scroll to bottom when new lines added
  useEffect(() => {
    if (terminalRef.current) {
      terminalRef.current.scrollTop = terminalRef.current.scrollHeight;
    }
  }, [lines]);

  const addLine = (
    content: string,
    type: TerminalLine["type"] = "output",
    plugin?: string,
    pid?: number
  ) => {
    const newLine: TerminalLine = {
      id: `${Date.now()}-${Math.random()}`,
      content,
      timestamp: new Date().toLocaleTimeString(),
      type,
      plugin,
      pid,
    };

    setLines((prev) => [...prev, newLine]);
  };

  const copyToClipboard = () => {
    const text = lines.map((l) => `[${l.timestamp}] ${l.content}`).join("\n");
    navigator.clipboard.writeText(text);
    toast({
      title: "Copied",
      description: "Terminal output copied to clipboard",
    });
  };

  const downloadLogs = () => {
    const text = lines.map((l) => `[${l.timestamp}] ${l.content}`).join("\n");
    const element = document.createElement("a");
    element.setAttribute(
      "href",
      "data:text/plain;charset=utf-8," + encodeURIComponent(text)
    );
    element.setAttribute("download", `volatility_logs_${Date.now()}.txt`);
    element.style.display = "none";
    document.body.appendChild(element);
    element.click();
    document.body.removeChild(element);
    toast({
      title: "Downloaded",
      description: "Logs saved to volatility_logs_*.txt",
    });
  };

  const clearTerminal = () => {
    setLines([]);
    toast({
      title: "Cleared",
      description: "Terminal output cleared",
    });
  };

  const getLineColor = (type: TerminalLine["type"]) => {
    switch (type) {
      case "error":
        return "text-red-400";
      case "success":
        return "text-green-400";
      case "info":
        return "text-blue-400";
      case "output":
      default:
        return "text-gray-300";
    }
  };

  if (isCollapsed) {
    return (
      <Card className="bg-gray-900 border-gray-700">
        <div className="flex items-center justify-between p-3">
          <span className="text-sm font-mono text-gray-400">{title}</span>
          <Button
            size="sm"
            variant="ghost"
            onClick={() => setIsCollapsed(false)}
            className="h-6 w-6 p-0"
          >
            <ChevronDown className="h-4 w-4" />
          </Button>
        </div>
      </Card>
    );
  }

  return (
    <Card className="bg-gray-900 border-gray-700 flex flex-col h-full">
      {/* Header */}
      <div className="flex items-center justify-between p-3 border-b border-gray-700">
        <div className="flex items-center gap-2">
          <div className={`h-2 w-2 rounded-full ${isConnected ? "bg-green-500" : "bg-red-500"}`} />
          <span className="text-sm font-mono font-bold text-white">{title}</span>
          <span className="text-xs text-gray-500">({lines.length} lines)</span>
        </div>
        <div className="flex items-center gap-1">
          <Button
            size="sm"
            variant="ghost"
            onClick={() => setIsExpanded(!isExpanded)}
            className="h-6 w-6 p-0"
            title={isExpanded ? "Minimize" : "Maximize"}
          >
            {isExpanded ? (
              <Minimize2 className="h-4 w-4" />
            ) : (
              <Maximize2 className="h-4 w-4" />
            )}
          </Button>
          <Button
            size="sm"
            variant="ghost"
            onClick={copyToClipboard}
            className="h-6 w-6 p-0"
            title="Copy to clipboard"
          >
            <Copy className="h-4 w-4" />
          </Button>
          <Button
            size="sm"
            variant="ghost"
            onClick={downloadLogs}
            className="h-6 w-6 p-0"
            title="Download logs"
          >
            <Download className="h-4 w-4" />
          </Button>
          <Button
            size="sm"
            variant="ghost"
            onClick={clearTerminal}
            className="h-6 w-6 p-0"
            title="Clear terminal"
          >
            <Trash2 className="h-4 w-4" />
          </Button>
          {collapsible && (
            <Button
              size="sm"
              variant="ghost"
              onClick={() => setIsCollapsed(true)}
              className="h-6 w-6 p-0"
            >
              <ChevronUp className="h-4 w-4" />
            </Button>
          )}
        </div>
      </div>

      {/* Terminal Output */}
      <div
        ref={terminalRef}
        className={`flex-1 overflow-y-auto p-4 font-mono text-sm bg-gray-950 ${
          isExpanded ? "max-h-none" : ""
        }`}
        style={!isExpanded ? { maxHeight } : undefined}
      >
        {lines.length === 0 ? (
          <div className="text-gray-500 text-center py-8">
            <p>Terminal awaiting Volatility plugin execution...</p>
            <p className="text-xs mt-2">
              Connected: {isConnected ? "✓" : "✗"}
            </p>
          </div>
        ) : (
          <div className="space-y-0">
            {lines.map((line) => (
              <div key={line.id} className={`${getLineColor(line.type)} whitespace-pre-wrap`}>
                <span className="text-gray-500">[{line.timestamp}]</span>
                {line.plugin && (
                  <span className="text-yellow-400 ml-2">[{line.plugin}]</span>
                )}
                {line.pid && (
                  <span className="text-purple-400 ml-1">PID:{line.pid}</span>
                )}
                <span className="ml-2">{line.content}</span>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Status Bar */}
      <div className="border-t border-gray-700 bg-gray-950 px-3 py-2 flex items-center justify-between text-xs text-gray-500">
        <div>
          Status: <span className={isConnected ? "text-green-400" : "text-red-400"}>
            {isConnected ? "Connected" : "Disconnected"}
          </span>
        </div>
        <div>Lines: {lines.length}</div>
      </div>
    </Card>
  );
};

export default TerminalPanel;
