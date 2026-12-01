import React from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

export default function ModuleReadinessChart({ modules }) {
  const activeCount = modules.filter((m) => m.status === "active").length;
  const plannedCount = modules.filter((m) => m.status !== "active").length;

  const chartData = [
    {
      category: "Active (Phase 1)",
      count: activeCount,
      color: "#38bdf8",
    },
    {
      category: "Planned (Phases 2–6)",
      count: plannedCount,
      color: "#334155",
    },
  ];

  return (
    <div className="chart-wrapper">
      <ResponsiveContainer width="100%" height={220}>
        <BarChart
          data={chartData}
          margin={{ top: 12, right: 16, left: -12, bottom: 4 }}
        >
          <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
          <XAxis
            dataKey="category"
            tick={{ fill: "#94a3b8", fontSize: 12 }}
            axisLine={{ stroke: "#1e293b" }}
            tickLine={false}
          />
          <YAxis
            allowDecimals={false}
            tick={{ fill: "#94a3b8", fontSize: 12 }}
            axisLine={{ stroke: "#1e293b" }}
            tickLine={false}
          />
          <Tooltip
            cursor={{ fill: "rgba(56, 189, 248, 0.08)" }}
            contentStyle={{
              backgroundColor: "#0f172a",
              border: "1px solid #1e3a5f",
              borderRadius: "8px",
              color: "#e2e8f0",
              fontSize: "13px",
            }}
          />
          <Bar dataKey="count" name="Modules" radius={[6, 6, 0, 0]} barSize={56}>
            {chartData.map((entry) => (
              <Cell key={entry.category} fill={entry.color} />
            ))}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}
