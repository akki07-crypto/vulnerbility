import React, { useState } from 'react';
import { ChevronDown, ChevronUp, ShieldAlert, Wrench, Info, AlertTriangle, Code, ExternalLink, BookOpen } from 'lucide-react';

const FindingsList = ({ findings = [] }) => {
  const [expandedIds, setExpandedIds] = useState({});

  const toggleExpand = (id) => {
    setExpandedIds(prev => ({
      ...prev,
      [id]: !prev[id]
    }));
  };

  const renderDetailedFix = (item) => {
    const fixDetail = item.fix_detail;
    const recommendation = item.recommendation || item.remediation || 'Manually review security parameters.';

    if (!fixDetail || Object.keys(fixDetail).length === 0) {
      return (
        <div style={{
          background: 'rgba(0, 206, 201, 0.08)',
          borderLeft: '3px solid #00cec9',
          padding: '14px 16px',
          borderRadius: '0 8px 8px 0'
        }}>
          <div style={{ fontSize: '12px', fontWeight: '700', color: '#00cec9', textTransform: 'uppercase', letterSpacing: '0.05em', marginBottom: '4px', display: 'flex', alignItems: 'center', gap: '6px' }}>
            <Wrench size={14} /> Fix Recommendation
          </div>
          <div style={{ color: '#e2e8f0', fontSize: '14px' }}>
            {recommendation}
          </div>
        </div>
      );
    }

    return (
      <div style={{ marginTop: '16px', display: 'flex', flexDirection: 'column', gap: '16px' }}>
        {/* Risk Explanation */}
        {fixDetail.risk && (
          <div style={{
            padding: '14px 16px',
            background: 'rgba(255, 71, 87, 0.1)',
            borderRadius: '10px',
            borderLeft: '4px solid #ff4757',
            color: '#ff6b81'
          }}>
            <div style={{ fontWeight: '700', fontSize: '13px', display: 'flex', alignItems: 'center', gap: '6px', marginBottom: '4px', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
              <AlertTriangle size={15} color="#ff4757" /> Impact Risk Assessment
            </div>
            <div style={{ fontSize: '14px', lineHeight: 1.5, color: '#f8fafc' }}>
              {fixDetail.risk}
            </div>
          </div>
        )}

        {/* Step by Step Fix */}
        {fixDetail.steps && fixDetail.steps.length > 0 && (
          <div style={{
            background: 'rgba(0, 206, 201, 0.05)',
            border: '1px solid rgba(0, 206, 201, 0.15)',
            borderRadius: '10px',
            padding: '16px'
          }}>
            <div style={{ fontSize: '13px', fontWeight: '700', color: '#00cec9', textTransform: 'uppercase', letterSpacing: '0.05em', marginBottom: '10px', display: 'flex', alignItems: 'center', gap: '6px' }}>
              <Wrench size={15} /> Step-by-Step Remediation Guide
            </div>
            <ol style={{ margin: 0, paddingLeft: '20px', color: '#e2e8f0', fontSize: '14px', lineHeight: 1.6 }}>
              {fixDetail.steps.map((step, idx) => (
                <li key={idx} style={{ marginBottom: '6px' }}>{step}</li>
              ))}
            </ol>
          </div>
        )}

        {/* Code Examples */}
        {fixDetail.code_examples && Object.keys(fixDetail.code_examples).length > 0 && (
          <div>
            <div style={{ fontSize: '13px', fontWeight: '700', color: '#a29bfe', textTransform: 'uppercase', letterSpacing: '0.05em', marginBottom: '10px', display: 'flex', alignItems: 'center', gap: '6px' }}>
              <Code size={15} /> Server Configuration & Code Snippets
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
              {Object.entries(fixDetail.code_examples).map(([tech, code]) => (
                <div key={tech} style={{ background: 'rgba(10, 12, 26, 0.8)', border: '1px solid rgba(255, 255, 255, 0.08)', borderRadius: '8px', padding: '12px' }}>
                  <span style={{
                    background: 'linear-gradient(135deg, #6c5ce7, #00cec9)',
                    color: '#fff',
                    padding: '3px 10px',
                    borderRadius: '4px',
                    fontSize: '11px',
                    fontWeight: '700',
                    textTransform: 'uppercase',
                    letterSpacing: '0.05em',
                    display: 'inline-block',
                    marginBottom: '8px'
                  }}>
                    {tech}
                  </span>
                  <pre style={{
                    margin: 0,
                    padding: '10px 12px',
                    background: '#090a16',
                    borderRadius: '6px',
                    overflowX: 'auto',
                    fontSize: '13px',
                    fontFamily: 'var(--font-code)',
                    color: '#38bdf8',
                    border: '1px solid rgba(255, 255, 255, 0.05)'
                  }}>
                    {code}
                  </pre>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Reference Links */}
        {fixDetail.reference_links && fixDetail.reference_links.length > 0 && (
          <div style={{ marginTop: '4px' }}>
            <div style={{ fontSize: '13px', fontWeight: '700', color: '#94a3b8', textTransform: 'uppercase', letterSpacing: '0.05em', marginBottom: '6px', display: 'flex', alignItems: 'center', gap: '6px' }}>
              <BookOpen size={14} /> Official Documentation & References
            </div>
            <ul style={{ margin: 0, paddingLeft: '20px', listStyleType: 'circle' }}>
              {fixDetail.reference_links.map((link, idx) => (
                <li key={idx} style={{ marginBottom: '4px' }}>
                  <a
                    href={link}
                    target="_blank"
                    rel="noopener noreferrer"
                    style={{ color: '#00cec9', textDecoration: 'none', fontSize: '13px', display: 'inline-flex', alignItems: 'center', gap: '4px' }}
                  >
                    {link} <ExternalLink size={12} />
                  </a>
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>
    );
  };

  if (!findings || findings.length === 0) {
    return (
      <div className="glass-card" style={{ padding: '40px', textAlign: 'center' }}>
        <ShieldAlert size={48} color="#2ed573" style={{ marginBottom: '16px', opacity: 0.8 }} />
        <h4 style={{ fontSize: '18px', color: '#2ed573', fontWeight: '700', marginBottom: '8px' }}>
          Clean Security Record
        </h4>
        <p style={{ color: '#94a3b8', fontSize: '14px' }}>
          No security vulnerabilities or misconfigurations detected in this scan.
        </p>
      </div>
    );
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      {findings.map((item, index) => {
        const itemKey = item.id || index;
        const isExpanded = !!expandedIds[itemKey];
        const title = item.finding_name || item.name || item.title || 'Security Indicator';
        const severity = item.severity || 'Low';
        const description = item.description || 'No detailed description provided.';
        const confidence = item.confidence || item.confidence_score;

        return (
          <div
            key={itemKey}
            className="glass-card"
            style={{
              padding: '20px 24px',
              cursor: 'pointer',
              borderLeft: `4px solid ${
                severity === 'Critical' ? '#ff4757' :
                severity === 'High' ? '#ff7f50' :
                severity === 'Medium' ? '#ffa502' :
                severity === 'Low' ? '#1e90ff' : '#70a1ff'
              }`
            }}
            onClick={() => toggleExpand(itemKey)}
          >
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
                <span className={`badge-sev badge-${severity}`}>
                  {severity}
                </span>
                <h4 style={{ fontSize: '16px', fontWeight: '600', color: '#f8fafc', margin: 0 }}>
                  {title}
                </h4>
              </div>

              <div style={{ display: 'flex', alignItems: 'center', gap: '16px' }}>
                {confidence && (
                  <span style={{ fontSize: '12px', color: '#94a3b8', background: 'rgba(255, 255, 255, 0.05)', padding: '4px 10px', borderRadius: '12px' }}>
                    Confidence: <strong>{confidence}%</strong>
                  </span>
                )}
                {isExpanded ? <ChevronUp size={20} color="#94a3b8" /> : <ChevronDown size={20} color="#94a3b8" />}
              </div>
            </div>

            {/* Expandable Content Area */}
            {isExpanded && (
              <div style={{ marginTop: '20px', paddingTop: '16px', borderTop: '1px solid rgba(255, 255, 255, 0.08)' }} onClick={e => e.stopPropagation()}>
                <div style={{ marginBottom: '16px' }}>
                  <div style={{ fontSize: '12px', fontWeight: '700', color: '#6c5ce7', textTransform: 'uppercase', letterSpacing: '0.05em', marginBottom: '6px', display: 'flex', alignItems: 'center', gap: '6px' }}>
                    <Info size={14} /> Description
                  </div>
                  <p style={{ color: '#e2e8f0', fontSize: '14.5px', lineHeight: 1.6 }}>
                    {description}
                  </p>
                </div>

                {renderDetailedFix(item)}
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
};

export default FindingsList;
