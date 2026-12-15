import React from "react";

interface QrSvgProps {
  size: number;
  modules: string;
  pixelSize?: number;
  label?: string;
}

// Pure SVG renderer for the authoritative C++23 ISO/IEC 18004 QR matrix.
// Always uses a 4-module white quiet zone and high-contrast dark modules for camera scanners.
export const QrSvg: React.FC<QrSvgProps> = ({
  size,
  modules,
  pixelSize = 216,
  label = "Sealed QR Pairing Code",
}) => {
  if (size <= 0 || modules.length < size * size) {
    return (
      <div
        className="flex items-center justify-center rounded-lg border border-dashed text-xs"
        style={{
          width: pixelSize,
          height: pixelSize,
          borderColor: "var(--border-strong)",
          color: "var(--ink-muted)",
        }}
      >
        QR unavailable
      </div>
    );
  }

  const quiet = 4;
  const viewBoxSize = size + quiet * 2;
  const rects: string[] = [];
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      if (modules[y * size + x] === "1") {
        rects.push(`M${x + quiet},${y + quiet}h1v1h-1z`);
      }
    }
  }

  return (
    <div
      className="inline-flex items-center justify-center rounded-xl border p-3"
      style={{ backgroundColor: "#ffffff", borderColor: "#e2e5ec" }}
    >
      <svg
        role="img"
        aria-label={label}
        width={pixelSize}
        height={pixelSize}
        viewBox={`0 0 ${viewBoxSize} ${viewBoxSize}`}
        shapeRendering="crispEdges"
      >
        <rect width={viewBoxSize} height={viewBoxSize} fill="#ffffff" />
        <path d={rects.join("")} fill="#111318" />
      </svg>
    </div>
  );
};
