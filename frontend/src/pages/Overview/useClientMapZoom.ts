import { type RefObject, useLayoutEffect, useRef, useState } from 'react';

interface MapDrag {
  pointerId: number;
  x: number;
  y: number;
  started: boolean;
}

const dragThreshold = 5;

export function useClientMapZoom(
  viewport: RefObject<HTMLElement | null>,
  mapHeight: number,
) {
  const [zoom, setZoom] = useState(1);
  const committedZoom = useRef(1);
  const requestedZoom = useRef(1);
  const pendingScroll = useRef<{ left: number; top: number } | undefined>(
    undefined,
  );

  useLayoutEffect(() => {
    committedZoom.current = zoom;
    const scroll = pendingScroll.current;
    if (!scroll) return;
    pendingScroll.current = undefined;
    // 场景尺寸提交后再移动滚动位置，确保浏览器按新的边界限制偏移。
    viewport.current?.scrollTo({ ...scroll, behavior: 'instant' });
  }, [viewport, zoom]);

  useLayoutEffect(() => {
    const view = viewport.current;
    if (!view) return;

    const wheel = (event: WheelEvent) => {
      if (
        !event.cancelable ||
        event.ctrlKey ||
        event.metaKey ||
        event.shiftKey ||
        event.altKey ||
        Math.abs(event.deltaY) <= Math.abs(event.deltaX)
      )
        return;

      const rect = view.getBoundingClientRect();
      const x = event.clientX - rect.left - view.clientLeft;
      const y = event.clientY - rect.top - view.clientTop;
      const sceneY = view.scrollTop + y;
      // 地图以下仍可直接滚动密集飞线。到缩放边界时也交回浏览器滚动。
      if (sceneY > mapHeight * committedZoom.current) return;

      const unit =
        event.deltaMode === WheelEvent.DOM_DELTA_LINE
          ? 16
          : event.deltaMode === WheelEvent.DOM_DELTA_PAGE
            ? view.clientHeight
            : 1;
      const next = Math.max(
        1,
        Math.min(
          4,
          requestedZoom.current * Math.exp((-event.deltaY * unit) / 450),
        ),
      );
      if (next === requestedZoom.current) return;
      event.preventDefault();

      // 连续滚轮事件可在同一帧内到达，按最后一次已提交的场景换算光标位置。
      const ratio = next / committedZoom.current;
      pendingScroll.current = {
        left: (view.scrollLeft + x) * ratio - x,
        top: sceneY * ratio - y,
      };
      requestedZoom.current = next;
      setZoom(next);
    };

    view.addEventListener('wheel', wheel, { passive: false });
    return () => view.removeEventListener('wheel', wheel);
  }, [viewport, mapHeight]);

  useLayoutEffect(() => {
    const view = viewport.current;
    if (!view) return;

    const controller = new AbortController();
    const { signal } = controller;
    let drag: MapDrag | undefined;
    let suppressClick = false;

    const clearDrag = () => {
      const pointerId = drag?.pointerId;
      drag = undefined;
      delete view.dataset.dragging;
      if (pointerId !== undefined && view.hasPointerCapture(pointerId))
        view.releasePointerCapture(pointerId);
    };

    const pointerDown = (event: PointerEvent) => {
      suppressClick = false;
      if (
        event.pointerType !== 'mouse' ||
        !event.isPrimary ||
        event.button !== 0
      )
        return;
      // 地图场景以外由浏览器处理滚动条；触屏继续使用原生滚动。
      if (
        event.defaultPrevented ||
        !(event.target instanceof Element) ||
        !event.target.closest('.vpn-client-map-scene') ||
        (view.scrollWidth <= view.clientWidth &&
          view.scrollHeight <= view.clientHeight)
      )
        return;

      drag = {
        pointerId: event.pointerId,
        x: event.clientX,
        y: event.clientY,
        started: false,
      };
    };

    const pointerMove = (event: PointerEvent) => {
      if (!drag || drag.pointerId !== event.pointerId) return;
      if (!(event.buttons & 1)) {
        clearDrag();
        return;
      }
      const dx = event.clientX - drag.x;
      const dy = event.clientY - drag.y;
      if (!drag.started) {
        if (Math.hypot(dx, dy) < dragThreshold) return;
        // 区分点击和拖动。拖动开始后，即使鼠标移出地图也会收到释放事件。
        drag.started = true;
        view.setPointerCapture(event.pointerId);
        view.dataset.dragging = 'true';
      }
      event.preventDefault();
      drag.x = event.clientX;
      drag.y = event.clientY;
      view.scrollBy({ left: -dx, top: -dy, behavior: 'instant' });
    };

    const pointerEnd = (event: PointerEvent) => {
      if (!drag || drag.pointerId !== event.pointerId) return;
      suppressClick = drag.started && event.type === 'pointerup';
      clearDrag();
    };

    view.addEventListener('pointerdown', pointerDown, { signal });
    window.addEventListener('pointermove', pointerMove, { signal });
    window.addEventListener('pointerup', pointerEnd, { signal });
    window.addEventListener('pointercancel', pointerEnd, { signal });
    view.addEventListener('lostpointercapture', pointerEnd, { signal });
    window.addEventListener('blur', clearDrag, { signal });
    view.addEventListener(
      'dragstart',
      (event) => {
        if (drag) event.preventDefault();
      },
      { signal },
    );
    view.addEventListener(
      'click',
      (event) => {
        if (!suppressClick || event.detail === 0) return;
        suppressClick = false;
        event.preventDefault();
        event.stopPropagation();
      },
      { capture: true, signal },
    );
    return () => {
      controller.abort();
      clearDrag();
    };
  }, [viewport]);

  return zoom;
}
