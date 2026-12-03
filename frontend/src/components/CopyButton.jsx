import React, { useState } from "react";
import { Check, ClipboardCopy } from "lucide-react";

export default function CopyButton({
  text,
  label = "Copy",
  copiedLabel = "Copied",
  className = "compact-copy-btn",
  title = "",
}) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async (event) => {
    event?.stopPropagation?.();
    if (!text) return;
    try {
      if (navigator?.clipboard?.writeText) {
        await navigator.clipboard.writeText(String(text));
      }
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  return (
    <button
      type="button"
      className={className}
      onClick={handleCopy}
      disabled={!text}
      title={title || label}
      aria-label={title || label}
    >
      {copied ? <Check size={13} /> : <ClipboardCopy size={13} />}
      <span>{copied ? copiedLabel : label}</span>
    </button>
  );
}
