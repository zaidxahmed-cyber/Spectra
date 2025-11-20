import PagePlaceholder from "./PagePlaceholder";
import { Shield } from "lucide-react";

export default function Analysis() {
  return (
    <PagePlaceholder
      title="Malicious Behavior Extractor"
      description="Analyze and extract malicious behavior patterns from system processes. This advanced analysis tool identifies suspicious activities and compares them against known threat signatures."
      icon={<Shield className="w-16 h-16" />}
    />
  );
}
