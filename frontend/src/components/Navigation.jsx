import React from 'react';
import { Icon } from './Icon';

export const CONSOLE_TABS = [
  { id: 'solution', label: 'Security Solution', icon: 'target' },
  { id: 'model-security', label: 'Model Security', icon: 'shield' },
  { id: 'detection', label: 'Intrusion Detection', icon: 'zap' },
  { id: 'dashboard', label: 'Dashboard', icon: 'activity' },
  { id: 'security-testing', label: 'Security Testing', icon: 'flask' },
  { id: 'audit', label: 'Audit Log', icon: 'fileText' },
  { id: 'research-results', label: 'Research Results', icon: 'barChart' },
];

export function Navigation({ activeTab, onSelectTab }) {
  return (
    <nav className="nav-tabs-container" aria-label="Main Navigation">
      <div className="nav-tabs" role="tablist">
        {CONSOLE_TABS.map((tab) => {
          const isActive = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              className={`nav-tab-btn ${isActive ? 'active' : ''}`}
              onClick={() => onSelectTab(tab.id)}
              type="button"
              role="tab"
              aria-selected={isActive}
              data-testid={`tab-${tab.id}`}
            >
              <Icon name={tab.icon} size={15} className="nav-tab-icon-svg" />
              <span className="nav-tab-title">{tab.label}</span>
            </button>
          );
        })}
      </div>
    </nav>
  );
}
