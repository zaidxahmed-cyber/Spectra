import React from 'react';
import { LucideIcon } from 'lucide-react';
import { cn } from '@/lib/utils';

interface StatCardProps {
  title: string;
  value: string | number;
  icon: LucideIcon;
  iconColor?: string;
  badge?: {
    text: string;
    variant: 'success' | 'danger' | 'warning' | 'info' | 'neutral';
  };
  trend?: {
    value: number;
    isPositive: boolean;
  };
  className?: string;
}

const badgeVariants = {
  success: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20',
  danger: 'bg-red-500/10 text-red-400 border-red-500/20',
  warning: 'bg-amber-500/10 text-amber-400 border-amber-500/20',
  info: 'bg-cyan-500/10 text-cyan-400 border-cyan-500/20',
  neutral: 'bg-slate-500/10 text-slate-400 border-slate-500/20',
};

export default function StatCard({
  title,
  value,
  icon: Icon,
  iconColor = 'text-cyan-400',
  badge,
  trend,
  className,
}: StatCardProps) {
  return (
    <div
      className={cn(
        'group relative bg-gradient-to-br from-slate-900/90 to-slate-900/50',
        'border border-slate-800/50 rounded-2xl p-6',
        'hover:border-slate-700/50 hover:shadow-xl hover:shadow-cyan-500/5',
        'transition-all duration-300 ease-out',
        'backdrop-blur-sm',
        className
      )}
    >
      {/* Gradient overlay on hover */}
      <div className="absolute inset-0 bg-gradient-to-br from-cyan-500/0 to-purple-500/0 group-hover:from-cyan-500/5 group-hover:to-purple-500/5 rounded-2xl transition-all duration-300" />
      
      <div className="relative">
        <div className="flex items-start justify-between mb-4">
          <div className={cn(
            'p-3 rounded-xl bg-slate-950/50 border border-slate-800/50',
            'group-hover:scale-110 group-hover:border-slate-700/50',
            'transition-all duration-300'
          )}>
            <Icon className={cn('w-6 h-6', iconColor)} />
          </div>
          
          {badge && (
            <span className={cn(
              'px-3 py-1 rounded-full text-xs font-semibold uppercase tracking-wider',
              'border backdrop-blur-sm',
              badgeVariants[badge.variant]
            )}>
              {badge.text}
            </span>
          )}
        </div>

        <div className="space-y-1">
          <h3 className="text-sm font-medium text-slate-400 uppercase tracking-wide">
            {title}
          </h3>
          <div className="flex items-baseline gap-3">
            <div className="text-3xl font-bold text-white tracking-tight">
              {value}
            </div>
            {trend && (
              <span className={cn(
                'text-sm font-medium',
                trend.isPositive ? 'text-emerald-400' : 'text-red-400'
              )}>
                {trend.isPositive ? '↑' : '↓'} {Math.abs(trend.value)}%
              </span>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
