import React from "react";
import { cn } from "@/lib/utils";

type HeaderProps = {
  icon: string;
  title: string;
  subtitle?: string;
  eyebrow?: string;
  actions?: React.ReactNode;
  rightMeta?: React.ReactNode;
};

export function PageShell({
  children,
  className,
}: {
  children: React.ReactNode;
  className?: string;
}) {
  return <div className={cn("page-shell", className)}>{children}</div>;
}

export function PageHeader({
  icon,
  title,
  eyebrow,
  actions,
  rightMeta,
}: HeaderProps) {
  return (
    <header className="page-header">
      <div className="page-header__main">
        <div className="page-header__icon">
          <span className="material-symbols-outlined">{icon}</span>
        </div>
        <div className="min-w-0">
          {eyebrow && <p className="page-eyebrow">{eyebrow}</p>}
          <div className="flex items-center gap-3">
            <h1 className="page-title">{title}</h1>
            {rightMeta}
          </div>
        </div>
      </div>
      {actions && <div className="page-actions">{actions}</div>}
    </header>
  );
}

export function SectionCard({
  title,
  action,
  children,
  className,
  bodyClassName,
}: {
  title: string;
  subtitle?: string;
  action?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
  bodyClassName?: string;
}) {
  return (
    <section className={cn("soc-card", className)}>
      <div className="soc-card__header">
        <div>
          <h2 className="soc-card__title">{title}</h2>
        </div>
        {action}
      </div>
      <div className={cn("soc-card__body", bodyClassName)}>{children}</div>
    </section>
  );
}

export function StatusChip({
  children,
  tone = "neutral",
  className,
}: {
  children: React.ReactNode;
  tone?: "neutral" | "info" | "success" | "warning" | "critical";
  className?: string;
}) {
  return (
    <span className={cn("status-chip", `status-chip--${tone}`, className)}>
      {children}
    </span>
  );
}

export function MetricCard({
  label,
  value,
  detail,
  icon,
  tone = "info",
}: {
  label: string;
  value: React.ReactNode;
  detail?: React.ReactNode;
  icon: string;
  tone?: "info" | "success" | "warning" | "critical";
}) {
  return (
    <div className={cn("metric-card", `metric-card--${tone}`)}>
      <div className="metric-card__top">
        <div>
          <p className="metric-card__label">{label}</p>
          <div className="metric-card__value">{value}</div>
        </div>
        <div className="metric-card__icon">
          <span className="material-symbols-outlined">{icon}</span>
        </div>
      </div>
      {detail && <div className="metric-card__detail">{detail}</div>}
    </div>
  );
}

export function EmptyState({
  icon,
  title,
}: {
  icon: string;
  title: string;
  description: string;
}) {
  return (
    <div className="empty-state">
      <div className="empty-state__icon">
        <span className="material-symbols-outlined">{icon}</span>
      </div>
      <p className="empty-state__title">{title}</p>
    </div>
  );
}
