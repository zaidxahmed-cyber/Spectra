import PagePlaceholder from "./PagePlaceholder";
import { BarChart3 } from "lucide-react";

export default function Detection() {
  return (
    <PagePlaceholder
      title="Early-Stage Malware Detection"
      description="Advanced detection system for identifying malware at its earliest stages before it can cause harm. View real-time alerts and historical detection data."
      icon={<BarChart3 className="w-16 h-16" />}
    />
  );
}
