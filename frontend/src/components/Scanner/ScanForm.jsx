import React, { useState } from 'react';
import api from '../../services/api';
import { Globe, Zap, ShieldCheck, CheckSquare, Square, AlertCircle, Play } from 'lucide-react';

const ScanForm = ({ onScanStarted, onQuickScanComplete }) => {
  const [url, setUrl] = useState('');
  const [scanType, setScanType] = useState('quick');
  const [confirmed, setConfirmed] = useState(false);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');

    if (!url.trim()) {
      setError('Please enter a target URL.');
      return;
    }

    if (!confirmed) {
      setError('You must confirm ownership or explicit authorization to scan this target.');
      return;
    }

    let targetUrl = url.trim();
    if (!targetUrl.startsWith('http://') && !targetUrl.startsWith('https://')) {
      targetUrl = 'http://' + targetUrl;
    }

    setLoading(true);

    try {
      const response = await api.post('/api/scan', {
        url: targetUrl,
        target_url: targetUrl,
        scan_type: scanType,
        confirmed: true
      });

      const data = response.data;
      setLoading(false);

      if (scanType === 'quick') {
        if (onQuickScanComplete) onQuickScanComplete(data);
      } else {
        if (onScanStarted) onScanStarted({ jobId: data.job_id, scanId: data.scan_id });
      }
    } catch (err) {
      setLoading(false);
      const msg = err.response?.data?.error || 'Failed to initialize scan.';
      setError(msg);
    }
  };

  return (
    <div className="glass-card" style={{ padding: '32px' }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: '12px', marginBottom: '24px' }}>
        <div style={{
          width: '42px',
          height: '42px',
          borderRadius: '12px',
          background: 'rgba(108, 92, 231, 0.15)',
          border: '1px solid rgba(108, 92, 231, 0.3)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center'
        }}>
          <Zap size={22} color="#6c5ce7" />
        </div>
        <div>
          <h3 style={{ fontSize: '20px', fontWeight: '700', color: '#f8fafc' }}>
            New Security Audit
          </h3>
          <p style={{ color: '#94a3b8', fontSize: '13px' }}>
            Launch automated vulnerability inspection against target web application
          </p>
        </div>
      </div>

      {error && (
        <div style={{
          background: 'rgba(255, 71, 87, 0.15)',
          border: '1px solid #ff4757',
          color: '#ff4757',
          padding: '12px 16px',
          borderRadius: '10px',
          fontSize: '14px',
          marginBottom: '20px',
          display: 'flex',
          alignItems: 'center',
          gap: '10px'
        }}>
          <AlertCircle size={18} />
          {error}
        </div>
      )}

      <form onSubmit={handleSubmit}>
        <div style={{ display: 'grid', gridTemplateColumns: '2fr 1fr', gap: '16px', marginBottom: '20px' }}>
          <div>
            <label style={{ display: 'block', fontSize: '12px', fontWeight: '700', color: '#94a3b8', marginBottom: '8px', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
              Target Web URL
            </label>
            <div style={{ position: 'relative' }}>
              <Globe size={18} color="#94a3b8" style={{ position: 'absolute', left: '16px', top: '50%', transform: 'translateY(-50%)' }} />
              <input
                type="text"
                className="form-input"
                style={{ paddingLeft: '46px' }}
                placeholder="https://example.com"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
              />
            </div>
          </div>

          <div>
            <label style={{ display: 'block', fontSize: '12px', fontWeight: '700', color: '#94a3b8', marginBottom: '8px', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
              Scan Depth
            </label>
            <select
              className="form-input"
              style={{ background: '#090a16', cursor: 'pointer' }}
              value={scanType}
              onChange={(e) => setScanType(e.target.value)}
            >
              <option value="quick">⚡ Quick Scan (Fast)</option>
              <option value="deep">🔍 Deep Audit (Async)</option>
            </select>
          </div>
        </div>

        {/* Ownership Checkbox */}
        <div
          onClick={() => setConfirmed(!confirmed)}
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: '12px',
            padding: '12px 16px',
            background: 'rgba(255, 255, 255, 0.03)',
            border: '1px solid rgba(255, 255, 255, 0.08)',
            borderRadius: '10px',
            marginBottom: '24px',
            cursor: 'pointer',
            userSelect: 'none'
          }}
        >
          {confirmed ? (
            <CheckSquare size={20} color="#00cec9" />
          ) : (
            <Square size={20} color="#94a3b8" />
          )}
          <span style={{ fontSize: '13.5px', color: confirmed ? '#f8fafc' : '#94a3b8', fontWeight: confirmed ? '500' : '400' }}>
            I confirm that I own this target URL or have explicit authorization to perform vulnerability testing.
          </span>
        </div>

        <button
          type="submit"
          className="btn-primary"
          style={{ width: '100%', justifyContent: 'center', padding: '14px' }}
          disabled={loading}
        >
          {loading ? (
            'Launching Scan...'
          ) : (
            <>
              <Play size={18} />
              Start Security Scan
            </>
          )}
        </button>
      </form>
    </div>
  );
};

export default ScanForm;
