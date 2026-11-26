import { Routes, Route } from "react-router-dom";
import Layout from "./components/Layout";
import Dashboard from "./components/Dashboard";
import Assessment from "./components/Assessment";
import AssessmentReport from "./components/AssessmentReport";
import SourceAnalysis from "./components/SourceAnalysis";
import Reports from "./components/Reports";

export default function App() {
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<Dashboard />} />
        <Route path="assessment" element={<Assessment />} />
        <Route path="assessment/:id" element={<AssessmentReport />} />
        <Route path="analysis" element={<SourceAnalysis />} />
        <Route path="reports" element={<Reports />} />
      </Route>
    </Routes>
  );
}
