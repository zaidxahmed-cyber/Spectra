import React from 'react';
import { Link } from 'react-router-dom';
import { ArrowRight, LucideIcon } from 'lucide-react';
import { cn } from '@/lib/utils';

interface QuickActionCardProps {
  to: string;
  title: string;
  description?: string;
  icon?: LucideIcon;
  iconColor?: string;
}

export default function QuickActionCard({
  to,
  title,
  description,
  icon: Icon,
  iconColor = 'text-cyan-400',
}: QuickActionCardProps) {
  return (
    <Link
      to={to}
      className={cn(
        'group relative block p-4 rounded-xl',
        'bg-slate-800/50 border border-slate-700/50',
        'hover:bg-slate-800 hover:border-slate-600/50',
        'hover:shadow-lg hover:shadow-cyan-500/5',
        'transition-all duration-300 ease-out',
        'backdrop-blur-sm'
      )}
    >
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-3 flex-1">
          {Icon && (
            <div className={cn(
              'p-2 rounded-lg bg-slate-900/50 border border-slate-700/50',
              'group-hover:scale-110 group-hover:border-slate-600/50',
              'transition-all duration-300'
            )}>
              <Icon className={cn('w-4 h-4', iconColor)} />
            </div>
          )}
          <div className="flex-1">
            <span className="text-slate-200 font-semibold text-sm group-hover:text-white transition-colors">
              {title}
            </span>
            {description && (
              <p className="text-xs text-slate-500 mt-0.5">{description}</p>
            )}
          </div>
        </div>
        
        <ArrowRight className={cn(
          'w-4 h-4 text-slate-600',
          'group-hover:text-cyan-400 group-hover:translate-x-1',
          'transition-all duration-300'
        )} />
      </div>
    </Link>
  );
}
