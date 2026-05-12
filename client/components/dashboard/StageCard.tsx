import React from 'react';
import { cn } from '@/lib/utils';

interface StageCardProps {
  stage: string;
  count: number;
  percentage: number;
  color: 'blue' | 'yellow' | 'orange' | 'red';
}

const colorVariants = {
  blue: {
    bg: 'from-blue-500/20 to-blue-600/10',
    bar: 'bg-gradient-to-r from-blue-500 to-blue-600',
    text: 'text-blue-400',
    glow: 'shadow-blue-500/20',
  },
  yellow: {
    bg: 'from-yellow-500/20 to-yellow-600/10',
    bar: 'bg-gradient-to-r from-yellow-500 to-yellow-600',
    text: 'text-yellow-400',
    glow: 'shadow-yellow-500/20',
  },
  orange: {
    bg: 'from-orange-500/20 to-orange-600/10',
    bar: 'bg-gradient-to-r from-orange-500 to-orange-600',
    text: 'text-orange-400',
    glow: 'shadow-orange-500/20',
  },
  red: {
    bg: 'from-red-500/20 to-red-600/10',
    bar: 'bg-gradient-to-r from-red-500 to-red-600',
    text: 'text-red-400',
    glow: 'shadow-red-500/20',
  },
};

export default function StageCard({ stage, count, percentage, color }: StageCardProps) {
  const variant = colorVariants[color];

  return (
    <div className={cn(
      'group relative bg-slate-950/80 rounded-xl p-5 border border-slate-800/50',
      'hover:border-slate-700/50 hover:shadow-lg',
      'transition-all duration-300 ease-out',
      'backdrop-blur-sm',
      variant.glow
    )}>
      {/* Gradient background on hover */}
      <div className={cn(
        'absolute inset-0 bg-gradient-to-br opacity-0 group-hover:opacity-100',
        'rounded-xl transition-opacity duration-300',
        variant.bg
      )} />

      <div className="relative space-y-3">
        <div className="text-xs text-slate-400 uppercase font-semibold tracking-wider">
          {stage.replace('-', ' ')}
        </div>
        
        <div className="flex items-end justify-between">
          <span className={cn('text-3xl font-bold', variant.text)}>
            {count}
          </span>
          <span className="text-sm text-slate-500 font-medium">
            {percentage}%
          </span>
        </div>

        {/* Progress bar */}
        <div className="relative w-full bg-slate-800/50 rounded-full h-2 overflow-hidden">
          <div
            className={cn(
              'h-2 rounded-full transition-all duration-500 ease-out',
              variant.bar
            )}
            style={{ width: `${percentage}%` }}
          />
        </div>
      </div>
    </div>
  );
}
