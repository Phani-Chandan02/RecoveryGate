import { BrowserRouter, Route, Routes } from "react-router-dom";
import { AppShell } from "./layouts/AppShell";
import { ExecutiveOverviewPage } from "./pages/ExecutiveOverviewPage";
import { ModulePlaceholderPage } from "./pages/ModulePlaceholderPage";

export function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route element={<AppShell />}>
          <Route path="/" element={<ExecutiveOverviewPage />} />
          <Route
            path="/applications"
            element={
              <ModulePlaceholderPage
                title="Application Inventory"
                phase="Phase 5 & 9"
                description="Register Kubernetes applications, components, criticality tiers, and recovery objectives."
              />
            }
          />
          <Route
            path="/dependencies"
            element={
              <ModulePlaceholderPage
                title="Dependency Explorer"
                phase="Phase 5, 8 & 9"
                description="Interactive React Flow dual-layer graph for functional dependencies and RBAC/Secret/network trust paths."
              />
            }
          />
          <Route
            path="/contracts"
            element={
              <ModulePlaceholderPage
                title="Recovery Contract Studio"
                phase="Phase 5 & 8"
                description="Author, validate, export, and cryptographically sign versioned YAML Recovery Contracts."
              />
            }
          />
          <Route
            path="/recovery-points"
            element={
              <ModulePlaceholderPage
                title="Backup & Recovery Points"
                phase="Phase 5 & 6"
                description="Velero recovery point inventory, taint classification, and verification history."
              />
            }
          />
          <Route
            path="/drills"
            element={
              <ModulePlaceholderPage
                title="Recovery Drill Centre"
                phase="Phase 6"
                description="Trigger, monitor, and inspect asynchronous restoration drills against disposable recovery environments."
              />
            }
          />
          <Route
            path="/incidents"
            element={
              <ModulePlaceholderPage
                title="Incident Workspace"
                phase="Phase 8 & 9"
                description="Register incident cases, mark compromised components, inspect blast radius, and generate quarantine-first recovery plans."
              />
            }
          />
          <Route
            path="/assurance"
            element={
              <ModulePlaceholderPage
                title="Recovery Assurance"
                phase="Phase 7 & 8"
                description="Detailed functional, database integrity, Trivy/Cosign/RBAC, PVC forensics, containment probe, and secret lineage results."
              />
            }
          />
          <Route
            path="/reports"
            element={
              <ModulePlaceholderPage
                title="Evidence & Reports"
                phase="Phase 7 & 8"
                description="JSON and HTML evidence reports with SHA-256 hashes and independent Ed25519 signature verification."
              />
            }
          />
          <Route
            path="/settings"
            element={
              <ModulePlaceholderPage
                title="Audit & Settings"
                phase="Phase 5 & 9"
                description="Role-based user access, audit trail history, and environment configuration."
              />
            }
          />
        </Route>
      </Routes>
    </BrowserRouter>
  );
}

export default App;
