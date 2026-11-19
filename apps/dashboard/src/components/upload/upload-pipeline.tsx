'use client';

import React from 'react';
import { Check } from 'lucide-react';
import { cn } from '../../lib/utils';
import type { PipelineStage, StageState, PipelineStageInfo } from '../../lib/types/files';

export interface PipelineStagePropItem {
  id: PipelineStage;
  label: string;
  state: StageState;
  stageNumber?: number | undefined;
}

export interface UploadPipelineProps {
  stages?: PipelineStagePropItem[] | undefined;
  currentStage?: PipelineStage | null | undefined;
  progressPercent?: number | undefined;
  className?: string | undefined;
}

const STAGE_ORDER: PipelineStage[] = ['upload', 'quarantine', 'scan', 'decision', 'promote'];

const STAGE_LABELS: Record<PipelineStage, string> = {
  upload: 'Upload',
  quarantine: 'Quarantine',
  scan: 'Scan',
  decision: 'Decision',
  promote: 'Promote',
};

function deriveStages(
  currentStage?: PipelineStage | null,
  isComplete?: boolean,
): PipelineStageInfo[] {
  if (currentStage === undefined || currentStage === null) {
    return STAGE_ORDER.map((id, idx) => ({
      id,
      stageNumber: idx + 1,
      label: STAGE_LABELS[id],
      state: 'pending' as StageState,
    }));
  }

  if (isComplete) {
    return STAGE_ORDER.map((id, idx) => ({
      id,
      stageNumber: idx + 1,
      label: STAGE_LABELS[id],
      state: 'completed' as StageState,
    }));
  }

  const activeIndex = STAGE_ORDER.indexOf(currentStage);

  return STAGE_ORDER.map((id, idx) => {
    let state: StageState = 'pending';
    if (idx < activeIndex) {
      state = 'completed';
    } else if (idx === activeIndex) {
      state = 'active';
    } else {
      state = 'pending';
    }
    return {
      id,
      stageNumber: idx + 1,
      label: STAGE_LABELS[id],
      state,
    };
  });
}

export function UploadPipeline({
  stages: customStages,
  currentStage,
  progressPercent,
  className,
}: UploadPipelineProps) {
  // 100 % at "promote" means the file reached trusted storage. 100 % at an earlier stage means the
  // pipeline stopped there (BLOCK / held for review / ERROR): that stage is done, later ones never ran.
  const finished = progressPercent === 100;
  const base = customStages ?? deriveStages(currentStage, finished && currentStage === 'promote');
  const resolvedStages =
    finished && currentStage && currentStage !== 'promote'
      ? base.map((st) =>
          st.id === currentStage ? { ...st, state: 'completed' as StageState } : st,
        )
      : base;

  return (
    <div
      className={cn(
        'rounded-2xl border border-[#242724] bg-[#141614] p-5 sm:p-6 flex flex-col justify-between',
        className,
      )}
    >
      <h3 className="text-base font-semibold text-white tracking-tight mb-5">Upload Pipeline</h3>

      <div className="w-full px-1 sm:px-2">
        <div className="relative w-full">
          {/* Connecting Line Layer */}
          <div className="absolute top-4 left-4 right-4 -translate-y-1/2 flex items-center z-0">
            {resolvedStages.slice(0, -1).map((stage, idx) => {
              const isCompleted = stage.state === 'completed';
              const nextStage = resolvedStages[idx + 1];
              const isNextConnected =
                isCompleted && (nextStage?.state === 'completed' || nextStage?.state === 'active');

              return (
                <div
                  key={`line-${stage.id}`}
                  className={cn(
                    'h-[2px] flex-1 transition-colors duration-200',
                    isNextConnected ? 'bg-[#d2f84b]' : 'bg-[#242724]',
                  )}
                />
              );
            })}
          </div>

          {/* Stepper Node & Label Columns Layer */}
          <div className="relative z-10 flex justify-between">
            {resolvedStages.map((stage, idx) => {
              const isCompleted = stage.state === 'completed';
              const isActive = stage.state === 'active';
              const stageNum = stage.stageNumber ?? idx + 1;

              return (
                <div key={stage.id} className="flex flex-col items-center">
                  <div
                    className={cn(
                      'h-8 w-8 rounded-full flex items-center justify-center text-xs font-semibold select-none transition-all duration-200',
                      isCompleted && 'bg-[#d2f84b] text-[#0a0b0a] font-bold shadow-xs',
                      isActive &&
                        'border-2 border-[#d2f84b] bg-[#141614] text-white font-bold shadow-[0_0_12px_rgba(210,248,75,0.25)] ring-2 ring-[#d2f84b]/20',
                      !isCompleted &&
                        !isActive &&
                        'border border-[#2e322e] bg-[#1a1d1a] text-neutral-400 font-medium',
                    )}
                  >
                    {isCompleted ? (
                      <Check className="h-4 w-4 stroke-[3]" />
                    ) : (
                      <span>{stageNum}</span>
                    )}
                  </div>
                  <span
                    className={cn(
                      'mt-2.5 text-center text-xs select-none transition-colors duration-200',
                      isCompleted && 'text-neutral-300 font-medium',
                      isActive && 'text-white font-semibold',
                      !isCompleted && !isActive && 'text-neutral-400 font-normal',
                    )}
                  >
                    {stage.label}
                  </span>
                </div>
              );
            })}
          </div>
        </div>
      </div>
    </div>
  );
}
