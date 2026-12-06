import { useMemo } from 'react';
import { encodeQrMatrix } from '../engine/qrInvite';

interface InviteQrCodeProps {
  value: string;
  sizePx?: number;
  label?: string;
}

export function InviteQrCode({ value, sizePx = 156, label = 'Room invitation QR code' }: InviteQrCodeProps) {
  const qr = useMemo(() => {
    try {
      return encodeQrMatrix(value);
    } catch {
      return null;
    }
  }, [value]);

  if (!qr) {
    return null;
  }

  const quiet = 4;
  const total = qr.size + quiet * 2;
  const rects: string[] = [];
  for (let r = 0; r < qr.size; r++) {
    for (let c = 0; c < qr.size; c++) {
      if (qr.modules[r][c]) {
        rects.push(`M${c + quiet},${r + quiet}h1v1h-1z`);
      }
    }
  }

  return (
    <div
      className="inline-block p-1.5 rounded-[4px] border bg-white"
      style={{ borderColor: 'var(--border)' }}
    >
      <svg
        role="img"
        aria-label={label}
        width={sizePx}
        height={sizePx}
        viewBox={`0 0 ${total} ${total}`}
        shapeRendering="crispEdges"
      >
        <rect width={total} height={total} fill="#ffffff" />
        <path d={rects.join('')} fill="#111111" />
      </svg>
    </div>
  );
}
