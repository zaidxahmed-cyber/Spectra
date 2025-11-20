import PagePlaceholder from "./PagePlaceholder";
import { Settings as SettingsIcon } from "lucide-react";

export default function Settings() {
  return (
    <PagePlaceholder
      title="Settings"
      description="Configure SPECTRA preferences, scanning options, notification settings, and system integration. Customize detection sensitivity and reporting parameters."
      icon={<SettingsIcon className="w-16 h-16" />}
    />
  );
}
