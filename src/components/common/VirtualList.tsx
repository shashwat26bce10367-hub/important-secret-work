import React, { useCallback, useMemo, useRef, useState } from 'react';

interface VirtualListProps<T> {
  items: T[];
  itemHeight: number;
  containerHeight?: number;
  maxHeightClassName?: string;
  overscan?: number;
  threshold?: number;
  className?: string;
  ariaLabel?: string;
  getKey: (item: T, index: number) => string;
  renderItem: (item: T, index: number) => React.ReactNode;
}

/**
 * Lightweight, zero-dependency virtualized viewport list.
 * - Directly renders items when count <= threshold (default 35) for zero overhead on small datasets.
 * - Windowed fixed-height virtualization for large datasets (hundreds to tens of thousands of rows)
 *   so DOM node count stays bounded to ~visible rows + overscan.
 */
function VirtualListInner<T>({
  items,
  itemHeight,
  containerHeight = 460,
  maxHeightClassName = '',
  overscan = 6,
  threshold = 35,
  className = '',
  ariaLabel,
  getKey,
  renderItem,
}: VirtualListProps<T>) {
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const [scrollTop, setScrollTop] = useState(0);

  const handleScroll = useCallback((e: React.UIEvent<HTMLDivElement>) => {
    setScrollTop(e.currentTarget.scrollTop);
  }, []);

  const totalCount = items.length;
  const shouldVirtualize = totalCount > threshold;

  const { startIndex, endIndex, topPadPx, bottomPadPx } = useMemo(() => {
    if (!shouldVirtualize || totalCount === 0) {
      return {
        startIndex: 0,
        endIndex: totalCount,
        topPadPx: 0,
        bottomPadPx: 0,
      };
    }

    const visibleCount = Math.ceil(containerHeight / Math.max(16, itemHeight));
    const start = Math.max(0, Math.floor(scrollTop / itemHeight) - overscan);
    const end = Math.min(totalCount, start + visibleCount + overscan * 2);
    return {
      startIndex: start,
      endIndex: end,
      topPadPx: start * itemHeight,
      bottomPadPx: Math.max(0, (totalCount - end) * itemHeight),
    };
  }, [shouldVirtualize, totalCount, containerHeight, itemHeight, scrollTop, overscan]);

  if (!shouldVirtualize) {
    return (
      <div
        role="list"
        aria-label={ariaLabel}
        className={`${maxHeightClassName} ${className}`.trim()}
      >
        {items.map((item, idx) => (
          <div key={getKey(item, idx)} role="listitem">
            {renderItem(item, idx)}
          </div>
        ))}
      </div>
    );
  }

  const slice = items.slice(startIndex, endIndex);

  return (
    <div
      ref={scrollRef}
      role="list"
      aria-label={ariaLabel}
      onScroll={handleScroll}
      style={{ maxHeight: `${containerHeight}px` }}
      className={`overflow-y-auto ${maxHeightClassName} ${className}`.trim()}
    >
      {topPadPx > 0 && <div style={{ height: `${topPadPx}px` }} aria-hidden="true" />}
      {slice.map((item, relIdx) => {
        const absIdx = startIndex + relIdx;
        return (
          <div key={getKey(item, absIdx)} role="listitem">
            {renderItem(item, absIdx)}
          </div>
        );
      })}
      {bottomPadPx > 0 && <div style={{ height: `${bottomPadPx}px` }} aria-hidden="true" />}
    </div>
  );
}

export const VirtualList = React.memo(VirtualListInner) as typeof VirtualListInner;
