import { Link, useLocation } from "react-router-dom";
import { cn } from "@/lib/utils";
import {
  Shield,
  Activity,
  TrendingUp,
  AlertCircle,
  BarChart3,
  Settings,
  HelpCircle,
  Menu,
  X,
} from "lucide-react";
import { useState } from "react";

const menuItems = [
  {
    label: "Malicious Behavior Extractor",
    icon: Shield,
    path: "/analysis",
    submenu: [
      { label: "Real-Time Behavior Analysis", path: "/analysis/behavior" },
      { label: "Historical Patterns", path: "/analysis/patterns" },
    ],
  },
  {
    label: "Process Monitoring",
    icon: Activity,
    path: "/monitoring",
    submenu: [
      { label: "Active Processes", path: "/monitoring/active" },
      { label: "Process History", path: "/monitoring/history" },
    ],
  },
  {
    label: "Suspicious Process",
    icon: AlertCircle,
    path: "/suspicious",
    submenu: [
      { label: "Suspicious Processes", path: "/suspicious/list" },
      { label: "Threat Assessment", path: "/suspicious/assessment" },
    ],
  },
  {
    label: "Memory Acquisition",
    icon: TrendingUp,
    path: "/memory",
    submenu: [
      { label: "Memory Dumps", path: "/memory/dumps" },
      { label: "Analysis Details", path: "/memory/details" },
    ],
  },
  {
    label: "Early-Stage Detector",
    icon: BarChart3,
    path: "/detection",
    submenu: [
      { label: "Real-Time Alerts", path: "/detection/alerts" },
      { label: "Detection History", path: "/detection/history" },
    ],
  },
];

const bottomMenuItems = [
  {
    label: "Settings",
    icon: Settings,
    path: "/settings",
  },
  {
    label: "Help",
    icon: HelpCircle,
    path: "/help",
  },
];

export default function Sidebar() {
  const location = useLocation();
  const [expandedMenus, setExpandedMenus] = useState<string[]>([]);
  const [mobileOpen, setMobileOpen] = useState(false);

  const toggleSubmenu = (path: string) => {
    setExpandedMenus((prev) =>
      prev.includes(path) ? prev.filter((p) => p !== path) : [...prev, path]
    );
  };

  const isActive = (path: string) => {
    return location.pathname.startsWith(path);
  };

  const isMobileOrTablet = typeof window !== "undefined" && window.innerWidth < 1024;

  return (
    <>
      {/* Mobile Menu Button */}
      <button
        onClick={() => setMobileOpen(!mobileOpen)}
        className="lg:hidden fixed top-4 left-4 z-50 p-2 hover:bg-sidebar-accent rounded-lg transition-colors"
      >
        {mobileOpen ? (
          <X className="w-6 h-6 text-sidebar-foreground" />
        ) : (
          <Menu className="w-6 h-6 text-sidebar-foreground" />
        )}
      </button>

      {/* Overlay for Mobile */}
      {mobileOpen && (
        <div
          className="fixed inset-0 bg-black/50 z-20 lg:hidden"
          onClick={() => setMobileOpen(false)}
        />
      )}

      {/* Sidebar */}
      <aside
        className={cn(
          "fixed left-0 top-0 h-screen bg-sidebar text-sidebar-foreground border-r border-sidebar-border",
          "flex flex-col",
          "transition-transform duration-300 ease-in-out",
          "z-30 lg:z-auto",
          "w-64",
          mobileOpen ? "translate-x-0" : "-translate-x-full lg:translate-x-0"
        )}
      >
        {/* Logo Section */}
        <div className="px-6 py-8 border-b border-sidebar-border">
          <h1 className="text-2xl font-bold text-sidebar-primary flex items-center gap-2">
            <Shield className="w-6 h-6" />
            SPECTRA
          </h1>
          <p className="text-xs text-sidebar-foreground/60 mt-1">
            Fileless Malware Detection
          </p>
        </div>

        {/* Main Menu */}
        <nav className="flex-1 overflow-y-auto py-6 px-4">
          <div className="space-y-2">
            {menuItems.map((item) => {
              const Icon = item.icon;
              const hasSubmenu = item.submenu && item.submenu.length > 0;
              const isItemActive = isActive(item.path);
              const isExpanded = expandedMenus.includes(item.path);

              return (
                <div key={item.path}>
                  <div
                    className={cn(
                      "flex items-center justify-between px-4 py-3 rounded-lg",
                      "transition-colors duration-200 cursor-pointer",
                      isItemActive
                        ? "bg-sidebar-accent text-sidebar-primary"
                        : "text-sidebar-foreground hover:bg-sidebar-accent/50"
                    )}
                    onClick={() => {
                      if (hasSubmenu) {
                        toggleSubmenu(item.path);
                      } else {
                        setMobileOpen(false);
                      }
                    }}
                  >
                    <Link
                      to={item.path}
                      onClick={(e) => {
                        if (hasSubmenu) {
                          e.preventDefault();
                        } else {
                          setMobileOpen(false);
                        }
                      }}
                      className="flex items-center gap-3 flex-1 min-w-0"
                    >
                      <Icon className="w-5 h-5 flex-shrink-0" />
                      <span className="text-sm font-medium truncate">
                        {item.label}
                      </span>
                    </Link>
                    {hasSubmenu && (
                      <div
                        className={cn(
                          "transition-transform duration-200",
                          isExpanded && "rotate-180"
                        )}
                      >
                        <svg
                          className="w-4 h-4"
                          fill="none"
                          stroke="currentColor"
                          viewBox="0 0 24 24"
                        >
                          <path
                            strokeLinecap="round"
                            strokeLinejoin="round"
                            strokeWidth={2}
                            d="M19 14l-7 7m0 0l-7-7m7 7V3"
                          />
                        </svg>
                      </div>
                    )}
                  </div>

                  {/* Submenu */}
                  {hasSubmenu && isExpanded && (
                    <div className="ml-4 mt-2 space-y-2">
                      {item.submenu.map((subitem) => (
                        <Link
                          key={subitem.path}
                          to={subitem.path}
                          onClick={() => setMobileOpen(false)}
                          className={cn(
                            "block px-4 py-2 rounded-lg text-sm transition-colors",
                            isActive(subitem.path)
                              ? "bg-sidebar-primary text-sidebar-primary-foreground"
                              : "text-sidebar-foreground/70 hover:text-sidebar-foreground hover:bg-sidebar-accent/30"
                          )}
                        >
                          {subitem.label}
                        </Link>
                      ))}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </nav>

        {/* Bottom Menu */}
        <div className="border-t border-sidebar-border p-4 space-y-2">
          {bottomMenuItems.map((item) => {
            const Icon = item.icon;
            const isItemActive = isActive(item.path);

            return (
              <Link
                key={item.path}
                to={item.path}
                onClick={() => setMobileOpen(false)}
                className={cn(
                  "flex items-center gap-3 px-4 py-3 rounded-lg",
                  "transition-colors duration-200",
                  isItemActive
                    ? "bg-sidebar-accent text-sidebar-primary"
                    : "text-sidebar-foreground hover:bg-sidebar-accent/50"
                )}
              >
                <Icon className="w-5 h-5" />
                <span className="text-sm font-medium">{item.label}</span>
              </Link>
            );
          })}
        </div>
      </aside>

      {/* Sidebar Spacer - adjusts main content */}
      <div className="hidden lg:block w-64 flex-shrink-0" />
    </>
  );
}
