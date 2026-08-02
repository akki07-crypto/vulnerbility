import React, { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import api from '../../services/api';
import { Loader2, CheckCircle, AlertTriangle, FileText, ArrowRight } from 'lucide-react';

const ScanStatus = ({ jobId, scanId, onComplete }) => {
  const [status, setStatus] = useState('queued');
  const [error, setError] = useState('');
  const navigate = useNavigate();

  useEffect(() => {
    if (!jobId) return;

    const checkStatus = async () => {
      try {
        const response = await api.get(`/api/scan/status/${jobId}`);
        const data = response.data;
        const currentStatus = data.status || 'running';
        setStatus(currentStatus);

        if (currentStatus === 'completed') {
          if (onComplete) onComplete(scanId);
        } else if (currentStatus === 'failed') {
          setError(data.error || 'Deep scan execution encountered an error.');
        }
      } catch (err) {
        console.error('Error fetching scan status:', err);
      }
    };

    checkStatus();
    const interval = setInterval(checkStatus, 3000);

    return () => clearInterval(interval);
  }, [jobId, scanId, onComplete]);

  return (
    <div className="glass-card" style={{ padding: '30px', marginTop: '24px', textAlign: 'center' }}>
      {status === 'completed' ? (
        <div>
          <div style={{
            width: '60px',
            height: '60px',
            borderRadius: '50%',
            background: 'rgba(46, 213, 115, 0.15)',
            border: '2px solid #2ed573',
            display: 'inline-flex',
            alignItems: 'center',
            justifyContent: 'center',
            marginBottom: '16px'
          }}>
            <CheckCircle size={32} color="#2ed573" />
          </div>
          <h3 style={{ fontSize: '22px', fontWeight: '700', color: '#f8fafc', marginBottom: '8px' }}>
            Deep Audit Completed!
          </h3>
          <p style={{ color: '#94a3b8', fontSize: '14px', marginBottom: '24px' }}>
            All deep scanning modules have completed execution. Your report is ready.
          </p>
          <button
            onClick={() => navigate(`/report/${scanId}`)}
            className="btn-primary"
            style={{ padding: '12px 28px', margin: '0 auto' }}
          >
            <FileText size={18} />
            View Security Audit Report
            <ArrowRight size={18} />
          </button>
        </div>
      ) : status === 'failed' ? (
        <div>
          <div style={{
            width: '60px',
            height: '60px',
            borderRadius: '50%',
            background: 'rgba(255, 71, 87, 0.15)',
            border: '2px solid #ff4757',
            display: 'inline-flex',
            alignItems: 'center',
            justifyContent: 'center',
            marginBottom: '16px'
          }}>
            <AlertTriangle size={32} color="#ff4757" />
          </div>
          <h3 style={{ fontSize: '20px', fontWeight: '700', color: '#ff4757', marginBottom: '8px' }}>
            Scan Execution Error
          </h3>
          <p style={{ color: '#94a3b8', fontSize: '14px' }}>{error}</p>
        </div>
      ) : (
        <div>
          <div style={{ display: 'inline-flex', alignItems: 'center', gap: '12px', marginBottom: '16px' }}>
            <div className="pulse-indicator" />
            <Loader2 size={32} color="#00cec9" style={{ animation: 'spin 1.5s linear infinite' }} />
          </div>
          <h3 style={{ fontSize: '20px', fontWeight: '700', color: '#f8fafc', marginBottom: '8px' }}>
            Running Deep Vulnerability Audit...
          </h3>
          <p style={{ color: '#94a3b8', fontSize: '14px' }}>
            Job ID: <code style={{ fontFamily: 'var(--font-code)', color: '#00cec9' }}>{jobId}</code> • Status: <strong style={{ textTransform: 'capitalize', color: '#a29bfe' }}>{status}</strong>
          </p>
          <style>{`
            @keyframes spin {
              from { transform: rotate(0deg); }
              to { transform: rotate(360deg); }
            }
          `}</style>
        </div>
      )}
    </div>
  );
};

export default ScanStatus;
