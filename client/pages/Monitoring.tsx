import PagePlaceholder from "./PagePlaceholder";
import { Activity } from "lucide-react";

export default function Monitoring() {
  return (
    <PagePlaceholder
      title="Process Monitoring"
      description="Real-time monitoring of system processes and their activities. Track process creation, memory usage, and system interactions to detect anomalous behavior."
      icon={<Activity className="w-16 h-16" />}
    />
  );
}
