import React, { useState, useEffect } from 'react';
import { useParams, Link } from 'react-router-dom';
import api from '../../services/api';
import FindingsList from './FindingsList';
import { Download, FileCode, FileSpreadsheet, FileText, ArrowLeft, ShieldCheck, Clock, Globe } from 'lucide-react';

const ReportViewer = () => {
  const { scanId } = useParams();
  const [report, setReport] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    const fetchReport = async () => {
      try {
        setLoading(true);
        const response = await api.get(`/api/report/${scanId}/json`);
        setReport(response.data);
      } catch (err) {
        console.error('Failed to load report:', err);
        setError(err.response?.data?.error || 'Failed to load report data.');
      } finally {
        setLoading(false);
      }
    };

    if (scanId) {
      fetchReport();
    }
  }, [scanId]);

  const handleDownload = (format) => {
    const baseUrl = import.meta.env.VITE_API_URL || 'http://localhost:5000';
    const token = localStorage.getItem('token');
    
    // Create download URL with format
    let url = `${baseUrl}/api/report/${scanId}/${format}`;
    if (format === 'html') {
      url = `${baseUrl}/api/report/${scanId}`;
    }

    // Trigger download via hidden anchor
    const link = document.createElement('a');
    link.href = url;
    link.target = '_blank';
    link.setAttribute('download', `vulnerability_report_${scanId}.${format}`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  };

  if (loading) {
    return (
      <div style={{ minHeight: '80vh', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
        <div style={{ textAlign: 'center' }}>
          <div className="pulse-indicator" style={{ width: '20px', height: '20px', margin: '0 auto 16px' }} />
          <p style={{ color: '#94a3b8' }}>Loading Security Audit Report #{scanId}...</p>
        </div>
      </div>
    );
  }

  if (error || !report) {
    return (
      <div style={{ padding: '40px 20px', maxWidth: '800px', margin: '0 auto' }}>
        <div className="glass-card" style={{ padding: '32px', textAlign: 'center' }}>
          <h3 style={{ color: '#ff4757', marginBottom: '12px' }}>Report Not Found</h3>
          <p style={{ color: '#94a3b8', marginBottom: '24px' }}>{error || 'Unable to retrieve report details.'}</p>
          <Link to="/" className="btn-secondary" style={{ textDecoration: 'none' }}>
            <ArrowLeft size={18} /> Back to Dashboard
          </Link>
        </div>
      </div>
    );
  }

  const findings = report.findings || [];
  const summary = report.summary || {};
  const targetUrl = report.target || 'Target Web App';

  // Calculate severity stats
  const critCount = summary.Critical || findings.filter(f => f.severity === 'Critical').length;
  const highCount = summary.High || findings.filter(f => f.severity === 'High').length;
  const medCount = summary.Medium || findings.filter(f => f.severity === 'Medium').length;
  const lowCount = summary.Low || findings.filter(f => f.severity === 'Low').length;

  return (
    <div style={{ padding: '40px 20px', maxWidth: '1100px', margin: '0 auto' }}>
      {/* Header Bar */}
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '32px' }}>
        <div>
          <Link to="/" style={{ color: '#00cec9', textDecoration: 'none', fontSize: '14px', display: 'inline-flex', alignItems: 'center', gap: '6px', marginBottom: '12px' }}>
            <ArrowLeft size={16} /> Back to Dashboard
          </Link>
          <h1 style={{ fontSize: '28px', fontWeight: '800', color: '#f8fafc' }}>
            Vulnerability Audit Report <span className="gradient-text">#{scanId}</span>
          </h1>
          <div style={{ display: 'flex', alignItems: 'center', gap: '16px', color: '#94a3b8', fontSize: '14px', marginTop: '6px' }}>
            <span style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
              <Globe size={16} color="#00cec9" /> {targetUrl}
            </span>
            <span>•</span>
            <span style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
              <Clock size={16} color="#a29bfe" /> {new Date(report.timestamp).toLocaleString()}
            </span>
          </div>
        </div>

        {/* Download Buttons */}
        <div style={{ display: 'flex', gap: '10px' }}>
          <button onClick={() => handleDownload('pdf')} className="btn-secondary" title="Download PDF Printable Document">
            <Download size={16} color="#ff4757" />
            PDF
          </button>
          <button onClick={() => handleDownload('html')} className="btn-secondary" title="Download HTML Executive Report">
            <FileText size={16} color="#00cec9" />
            HTML
          </button>
          <button onClick={() => handleDownload('json')} className="btn-secondary" title="Download JSON Data">
            <FileCode size={16} color="#a29bfe" />
            JSON
          </button>
          <button onClick={() => handleDownload('csv')} className="btn-secondary" title="Download CSV Spreadsheet">
            <FileSpreadsheet size={16} color="#2ed573" />
            CSV
          </button>
        </div>
      </div>

      {/* Summary Stat Badges Grid */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: '16px', marginBottom: '32px' }}>
        <div className="glass-card" style={{ padding: '20px', borderLeft: '4px solid #ff4757' }}>
          <div style={{ fontSize: '12px', fontWeight: '700', color: '#ff4757', textTransform: 'uppercase' }}>Critical</div>
          <div style={{ fontSize: '28px', fontWeight: '800', marginTop: '4px' }}>{critCount}</div>
        </div>
        <div className="glass-card" style={{ padding: '20px', borderLeft: '4px solid #ff7f50' }}>
          <div style={{ fontSize: '12px', fontWeight: '700', color: '#ff7f50', textTransform: 'uppercase' }}>High</div>
          <div style={{ fontSize: '28px', fontWeight: '800', marginTop: '4px' }}>{highCount}</div>
        </div>
        <div className="glass-card" style={{ padding: '20px', borderLeft: '4px solid #ffa502' }}>
          <div style={{ fontSize: '12px', fontWeight: '700', color: '#ffa502', textTransform: 'uppercase' }}>Medium</div>
          <div style={{ fontSize: '28px', fontWeight: '800', marginTop: '4px' }}>{medCount}</div>
        </div>
        <div className="glass-card" style={{ padding: '20px', borderLeft: '4px solid #1e90ff' }}>
          <div style={{ fontSize: '12px', fontWeight: '700', color: '#1e90ff', textTransform: 'uppercase' }}>Low</div>
          <div style={{ fontSize: '28px', fontWeight: '800', marginTop: '4px' }}>{lowCount}</div>
        </div>
      </div>

      {/* Detailed Findings List */}
      <div style={{ marginBottom: '20px' }}>
        <h3 style={{ fontSize: '20px', fontWeight: '700', color: '#f8fafc', marginBottom: '16px' }}>
          Detailed Vulnerability Inspection
        </h3>
        <FindingsList findings={findings} />
      </div>
    </div>
  );
};

export default ReportViewer;
