import PagePlaceholder from "./PagePlaceholder";
import { TrendingUp } from "lucide-react";

export default function Memory() {
  return (
    <PagePlaceholder
      title="Memory Acquisition & Analysis"
      description="Capture and analyze system memory dumps. Detect injected code, unauthorized memory modifications, and hidden malware residing in process memory."
      icon={<TrendingUp className="w-16 h-16" />}
    />
  );
}
