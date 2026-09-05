import { useEffect, useState } from 'react';
import QRCode from 'qrcode';

interface QrCodeProps {
  /** Payload encoded into the QR — never leaves the browser. */
  value: string;
  /** Rendered square size in CSS pixels. */
  size?: number;
  /** Image alt text (screen readers). */
  alt: string;
}

/**
 * Locally-rendered QR code. The payload (e.g. a `otpauth://` TOTP
 * provisioning URI) contains live secrets, so it is encoded in-page
 * via the `qrcode` encoder — no third-party image service, no
 * network round-trip.
 */
export function QrCode({ value, size = 176, alt }: QrCodeProps) {
  const [src, setSrc] = useState<string | undefined>(undefined);

  useEffect(() => {
    let cancelled = false;
    // 2x raster for crisp rendering; margin = quiet zone (4 modules
    // is the spec minimum, 2 keeps the code compact at this size).
    QRCode.toDataURL(value, { width: size * 2, margin: 2 })
      .then((url) => {
        if (!cancelled) setSrc(url);
      })
      .catch(() => {
        if (!cancelled) setSrc(undefined);
      });
    return () => {
      cancelled = true;
    };
  }, [value, size]);

  if (src === undefined) return null;
  return <img className="cim-qr" src={src} width={size} height={size} alt={alt} />;
}
