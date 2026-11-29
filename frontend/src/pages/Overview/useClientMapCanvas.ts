import { type RefObject, useLayoutEffect } from 'react';
import {
  type clientMapLayout,
  flightPoint,
  type MapFlight,
} from './clientMapGeometry';

export const uploadColor = '#ffac79';
export const downloadColor = '#72e8ff';

export interface MapRates {
  upload: number;
  download: number;
}

export interface BasemapPaths {
  land: Path2D;
  borders: Path2D;
}

const hasTraffic = (rate: number) => Number.isFinite(rate) && rate > 0;

function drawPulse(
  context: CanvasRenderingContext2D,
  flight: MapFlight,
  progress: number,
  reverse: boolean,
  speed: number,
  color: string,
  screenUnit: number,
) {
  const size = Math.min(0.24, 0.07 + Math.log10(1 + speed) * 0.015);
  const to = Math.min(1, progress);
  const from = Math.max(0, progress - size);
  if (from >= to) return;
  const pointAt = (t: number) => flightPoint(flight, reverse ? 1 - t : t);
  const head = pointAt(to);
  const tail = pointAt(from);
  const gradient = context.createLinearGradient(tail.x, tail.y, head.x, head.y);
  gradient.addColorStop(0, `${color}00`);
  gradient.addColorStop(0.82, color);
  gradient.addColorStop(1, '#f2fcff');
  context.beginPath();
  context.moveTo(tail.x, tail.y);
  for (let segment = 1; segment <= 5; segment++) {
    const point = pointAt(from + ((to - from) * segment) / 5);
    context.lineTo(point.x, point.y);
  }
  context.strokeStyle = color;
  context.globalAlpha = 0.15;
  context.lineWidth = 6 * screenUnit;
  context.stroke();
  context.strokeStyle = gradient;
  context.globalAlpha = 1;
  context.lineWidth = 2 * screenUnit;
  context.stroke();
}

export function useClientMapCanvas(
  viewport: RefObject<HTMLElement | null>,
  background: RefObject<HTMLCanvasElement | null>,
  foreground: RefObject<HTMLCanvasElement | null>,
  layout: ReturnType<typeof clientMapLayout>,
  basemap: BasemapPaths | undefined,
  rates: Map<string, MapRates>,
  highlighted: string | null,
  zoom: number,
) {
  useLayoutEffect(() => {
    const view = viewport.current;
    const base = background.current;
    const motion = foreground.current;
    const baseContext = base?.getContext('2d');
    const motionContext = motion?.getContext('2d');
    if (!view || !base || !motion || !baseContext || !motionContext) return;

    const preference = window.matchMedia('(prefers-reduced-motion: reduce)');
    let frame = 0;
    let frameTime = 0;
    const animated = layout.flights.flatMap((flight, index) => {
      const rate = rates.get(flight.id);
      return rate && (hasTraffic(rate.upload) || hasTraffic(rate.download))
        ? [{ flight, rate, index }]
        : [];
    });
    let width = 0;
    let height = 0;
    let ratio = 1;
    const screenUnit = 1 / zoom;

    function contextFor(
      canvas: HTMLCanvasElement,
      context: CanvasRenderingContext2D,
      left: number,
      top: number,
    ) {
      const pixelsWide = Math.round(width * ratio);
      const pixelsHigh = Math.round(height * ratio);
      if (canvas.width !== pixelsWide || canvas.height !== pixelsHigh) {
        canvas.width = pixelsWide;
        canvas.height = pixelsHigh;
        canvas.style.height = `${height}px`;
      }
      context.setTransform(ratio, 0, 0, ratio, 0, 0);
      context.clearRect(0, 0, width, height);
      context.translate(-left, -top);
      context.scale(zoom, zoom);
    }

    const paintBackground = () => {
      contextFor(base, baseContext, view.scrollLeft, view.scrollTop);
      if (basemap) {
        baseContext.save();
        baseContext.translate(layout.offsetX, layout.offsetY);
        baseContext.scale(layout.scale, layout.scale);
        baseContext.fillStyle = '#19334b';
        baseContext.fill(basemap.land);
        baseContext.lineWidth = (0.7 * screenUnit) / layout.scale;
        baseContext.strokeStyle = '#527393';
        baseContext.stroke(basemap.land);
        baseContext.strokeStyle = '#42627e';
        baseContext.stroke(basemap.borders);
        baseContext.restore();
      }

      for (const flight of layout.flights) {
        const selected = flight.id === highlighted;
        const rate = rates.get(flight.id);
        const active =
          rate && (hasTraffic(rate.upload) || hasTraffic(rate.download));
        baseContext.beginPath();
        baseContext.moveTo(flight.from.x, flight.from.y);
        baseContext.quadraticCurveTo(
          flight.control.x,
          flight.control.y,
          flight.to.x,
          flight.to.y,
        );
        baseContext.lineWidth = (selected ? 2 : 1) * screenUnit;
        baseContext.strokeStyle = selected
          ? '#c5e9ff'
          : active
            ? '#5b8dab'
            : '#405c74';
        baseContext.stroke();
        baseContext.beginPath();
        baseContext.arc(
          flight.from.x,
          flight.from.y,
          3 * screenUnit,
          0,
          2 * Math.PI,
        );
        baseContext.fillStyle = active ? '#9eeaff' : '#7799b2';
        baseContext.fill();
      }
      const { x, y } = layout.hub;
      baseContext.beginPath();
      baseContext.arc(x, y, 9 * screenUnit, 0, 2 * Math.PI);
      baseContext.lineWidth = screenUnit;
      baseContext.strokeStyle = '#72e8ff70';
      baseContext.stroke();
      baseContext.beginPath();
      baseContext.arc(x, y, 4 * screenUnit, 0, 2 * Math.PI);
      baseContext.fillStyle = downloadColor;
      baseContext.fill();
    };

    const animate = (now: number) => {
      if (now - frameTime >= 30) {
        frameTime = now;
        const top = view.scrollTop;
        contextFor(motion, motionContext, view.scrollLeft, top);
        motionContext.lineCap = 'round';
        for (const { flight, rate, index } of animated) {
          const ys = [flight.from.y, flight.control.y, flight.to.y];
          if (
            Math.min(...ys) * zoom > top + height ||
            Math.max(...ys) * zoom < top
          )
            continue;
          // 以流量采样决定该方向是否有亮段；相同路径位置用于静态线、标注和动画。
          const phase = (now / 2700 + index * 0.37) % 1.32;
          if (hasTraffic(rate.upload))
            drawPulse(
              motionContext,
              flight,
              phase,
              false,
              rate.upload,
              uploadColor,
              screenUnit,
            );
          if (hasTraffic(rate.download))
            drawPulse(
              motionContext,
              flight,
              (phase + 0.64) % 1.32,
              true,
              rate.download,
              downloadColor,
              screenUnit,
            );
        }
      }
      frame = requestAnimationFrame(animate);
    };

    const paint = () => {
      width = view.clientWidth;
      height = view.clientHeight;
      if (!width || !height) return;
      // 只分配可视区画布，密集地图的滚动内容不会把画布撑到浏览器的像素上限。
      ratio = Math.min(window.devicePixelRatio || 1, 2);
      paintBackground();
      contextFor(motion, motionContext, view.scrollLeft, view.scrollTop);
      cancelAnimationFrame(frame);
      if (!preference.matches && animated.length)
        frame = requestAnimationFrame(animate);
    };

    paint();
    const resize = new ResizeObserver(paint);
    resize.observe(view);
    view.addEventListener('scroll', paint, { passive: true });
    preference.addEventListener('change', paint);
    return () => {
      cancelAnimationFrame(frame);
      resize.disconnect();
      view.removeEventListener('scroll', paint);
      preference.removeEventListener('change', paint);
    };
  }, [
    viewport,
    background,
    foreground,
    layout,
    basemap,
    rates,
    highlighted,
    zoom,
  ]);
}
