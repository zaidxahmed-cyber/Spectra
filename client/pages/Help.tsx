import PagePlaceholder from "./PagePlaceholder";
import { HelpCircle } from "lucide-react";

export default function Help() {
  return (
    <PagePlaceholder
      title="Help & Documentation"
      description="Comprehensive documentation and guides for using SPECTRA. Find answers to frequently asked questions, view tutorials, and access support resources."
      icon={<HelpCircle className="w-16 h-16" />}
    />
  );
}
