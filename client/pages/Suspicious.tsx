import PagePlaceholder from "./PagePlaceholder";
import { AlertTriangle } from "lucide-react";

export default function Suspicious() {
  return (
    <PagePlaceholder
      title="Suspicious Process Detection"
      description="Identify and analyze processes that exhibit suspicious characteristics. Review threat assessments and detailed analysis of potentially malicious activities."
      icon={<AlertTriangle className="w-16 h-16" />}
    />
  );
}
