import React, { useMemo, useState } from "react";
import { ChevronDown, ChevronRight, Code2 } from "lucide-react";
import CopyButton from "./CopyButton";
import { maskEvidenceValue, summarizeEvidence } from "../utils/formatters";

const JSON_TOKEN_REGEX =
  /("(\\u[a-zA-Z0-9]{4}|\\[^u]|[^\\"])*"(\s*:)?|\b(true|false|null)\b|-?\d+(?:\.\d*)?(?:[eE][+-]?\d+)?)/g;

function renderHighlightedJson(jsonString) {
  const nodes = [];
  let lastIndex = 0;
  let match;
  let keyCounter = 0;

  JSON_TOKEN_REGEX.lastIndex = 0;
  while ((match = JSON_TOKEN_REGEX.exec(jsonString)) !== null) {
    if (match.index > lastIndex) {
      nodes.push(jsonString.slice(lastIndex, match.index));
    }
    const token = match[0];
    let tokenClass = "json-number";
    if (token.startsWith('"')) {
      tokenClass = token.endsWith(":") ? "json-key" : "json-string";
    } else if (token === "true" || token === "false") {
      tokenClass = "json-boolean";
    } else if (token === "null") {
      tokenClass = "json-null";
    }
    nodes.push(
      <span key={`tok-${keyCounter++}`} className={tokenClass}>
        {token}
      </span>
    );
    lastIndex = match.index + token.length;
  }

  if (lastIndex < jsonString.length) {
    nodes.push(jsonString.slice(lastIndex));
  }
  return nodes;
}

export default function TechnicalEvidencePanel({
  title = "Technical Evidence",
  data,
  summaryItems = null,
  isAdminView = false,
  emptyMessage = "No additional technical evidence recorded.",
  defaultExpanded = false,
}) {
  const [expanded, setExpanded] = useState(defaultExpanded);

  const sanitizedData = useMemo(
    () => maskEvidenceValue(data, isAdminView),
    [data, isAdminView]
  );

  const computedSummary = useMemo(() => {
    if (Array.isArray(summaryItems)) return summaryItems;
    return summarizeEvidence(data, isAdminView);
  }, [summaryItems, data, isAdminView]);

  const formattedJson = useMemo(() => {
    if (sanitizedData === null || sanitizedData === undefined) return "";
    if (typeof sanitizedData === "string") return sanitizedData;
    return JSON.stringify(sanitizedData, null, 2);
  }, [sanitizedData]);

  const hasData =
    sanitizedData !== null &&
    sanitizedData !== undefined &&
    (typeof sanitizedData !== "object" || Object.keys(sanitizedData).length > 0);

  return (
    <div className="technical-evidence-wrap">
      {computedSummary.length > 0 ? (
        <dl className="evidence-summary-grid">
          {computedSummary.map((item) => (
            <div key={item.key || item.label} className="evidence-summary-item">
              <dt>{item.label}</dt>
              <dd>{item.value}</dd>
            </div>
          ))}
        </dl>
      ) : (
        !hasData && <p className="kpi-meta">{emptyMessage}</p>
      )}

      {hasData && (
        <div className="evidence-toggle-bar">
          <button
            type="button"
            className="refresh-btn"
            aria-expanded={expanded}
            onClick={() => setExpanded((prev) => !prev)}
          >
            {expanded ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
            <Code2 size={14} />
            <span>
              {expanded
                ? `Hide ${title}`
                : `View ${title}`}
            </span>
          </button>

          {expanded && (
            <CopyButton
              text={formattedJson}
              label="Copy Evidence"
              copiedLabel="Evidence Copied"
              className="refresh-btn"
            />
          )}
        </div>
      )}

      {expanded && hasData && (
        <pre className="evidence-pre evidence-json-box" aria-label={title}>
          {renderHighlightedJson(formattedJson)}
        </pre>
      )}
    </div>
  );
}
