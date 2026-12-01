import React from "react";
import { Info } from "lucide-react";

export default function SectionPlaceholderPage({ sectionId }) {
  return (
    <div className="page-stack">
      <div className="card placeholder-card">
        <h2 className="placeholder-title">Section Not Found</h2>
        <div className="placeholder-notice">
          <Info size={16} />
          <span>
            No module is registered for section <code>{sectionId}</code>.
          </span>
        </div>
      </div>
    </div>
  );
}
