import React, { useState, useEffect } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import api from '../../services/api';
import StatsCard from './StatsCard';
import ScanForm from '../Scanner/ScanForm';
import ScanStatus from '../Scanner/ScanStatus';
import FindingsList from '../Reports/FindingsList';
import { Shield, AlertTriangle, ShieldCheck, Activity, Eye, ArrowRight, Clock, FileText } from 'lucide-react';

const Dashboard = () => {
  const [scans, setScans] = useState([]);
  const [activeJob, setActiveJob] = useState(null); // { jobId, scanId }
  const [quickResult, setQuickResult] = useState(null); // Quick scan result data
  const [loadingScans, setLoadingScans] = useState(true);
  const navigate = useNavigate();

  const fetchScans = async () => {
    try {
      setLoadingScans(true);
      const response = await api.get('/api/scans');
      setScans(response.data.scans || []);
    } catch (err) {
      console.error('Error fetching scans:', err);
    } finally {
      setLoadingScans(false);
    }
  };

  useEffect(() => {
    fetchScans();
  }, []);

  const handleScanStarted = ({ jobId, scanId }) => {
    setQuickResult(null);
    setActiveJob({ jobId, scanId });
  };

  const handleQuickScanComplete = (resultData) => {
    setActiveJob(null);
    setQuickResult(resultData);
    fetchScans();
  };

  const handleDeepScanComplete = () => {
    fetchScans();
  };

  // Calculate dashboard stats
  const totalScans = scans.length;
  let criticalCount = 0;
  let highCount = 0;
  let secureScans = 0;

  scans.forEach((scan) => {
    const summary = scan.summary || {};
    const crit = summary.Critical || summary.CRITICAL || 0;
    const high = summary.High || summary.HIGH || 0;
    
    criticalCount += crit;
    highCount += high;
    
    if (crit === 0 && high === 0 && scan.status === 'completed') {
      secureScans += 1;
    }
  });

  return (
    <div style={{ padding: '40px 20px', maxWidth: '1200px', margin: '0 auto' }}>
      {/* Top Banner */}
      <div style={{ marginBottom: '36px' }}>
        <h1 style={{ fontSize: '32px', fontWeight: '800', color: '#f8fafc', marginBottom: '8px' }}>
          Security Audit <span className="gradient-text">Dashboard</span>
        </h1>
        <p style={{ color: '#94a3b8', fontSize: '15px' }}>
          Monitor web application vulnerability metrics, launch audits, and review security compliance.
        </p>
      </div>

      {/* Stats Cards Grid */}
      <div style={{
        display: 'grid',
        gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))',
        gap: '20px',
        marginBottom: '40px'
      }}>
        <StatsCard
          title="Total Scans"
          value={totalScans}
          icon={Activity}
          color="#6c5ce7"
          subtitle="Total target audits run"
        />
        <StatsCard
          title="Critical Risk"
          value={criticalCount}
          icon={AlertTriangle}
          color="#ff4757"
          subtitle="Action required immediately"
        />
        <StatsCard
          title="High Severity"
          value={highCount}
          icon={Shield}
          color="#ffa502"
          subtitle="Priority vulnerabilities"
        />
        <StatsCard
          title="Secure Targets"
          value={secureScans}
          icon={ShieldCheck}
          color="#00cec9"
          subtitle="Passed security checks"
        />
      </div>

      {/* Main Content Layout */}
      <div style={{ display: 'grid', gridTemplateColumns: '1fr', gap: '32px' }}>
        {/* Scan Form Component */}
        <ScanForm
          onScanStarted={handleScanStarted}
          onQuickScanComplete={handleQuickScanComplete}
        />

        {/* Active Deep Scan Status Indicator */}
        {activeJob && (
          <ScanStatus
            jobId={activeJob.jobId}
            scanId={activeJob.scanId}
            onComplete={handleDeepScanComplete}
          />
        )}

        {/* Immediate Quick Scan Results Display */}
        {quickResult && (
          <div className="glass-card" style={{ padding: '32px' }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '24px' }}>
              <div>
                <h3 style={{ fontSize: '20px', fontWeight: '700', color: '#f8fafc' }}>
                  Quick Scan Results <span className="gradient-text">#{quickResult.scan_id}</span>
                </h3>
                <p style={{ color: '#94a3b8', fontSize: '13px' }}>
                  Vulnerabilities identified in instantaneous check
                </p>
              </div>
              <button
                onClick={() => navigate(`/report/${quickResult.scan_id}`)}
                className="btn-primary"
              >
                <FileText size={16} />
                Full Audit Report
                <ArrowRight size={16} />
              </button>
            </div>

            <FindingsList findings={quickResult.findings || []} />
          </div>
        )}

        {/* Recent Scan History List */}
        <div className="glass-card" style={{ padding: '32px' }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '24px' }}>
            <h3 style={{ fontSize: '20px', fontWeight: '700', color: '#f8fafc' }}>
              Recent Scan History
            </h3>
            <button onClick={fetchScans} className="btn-secondary" style={{ fontSize: '13px' }}>
              Refresh History
            </button>
          </div>

          {loadingScans ? (
            <div style={{ textAlign: 'center', padding: '40px', color: '#94a3b8' }}>
              Loading scan records...
            </div>
          ) : scans.length === 0 ? (
            <div style={{ textAlign: 'center', padding: '40px', color: '#94a3b8' }}>
              No previous scan history found. Launch a scan above to get started.
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
              {scans.map((scan) => {
                const summary = scan.summary || {};
                const crit = summary.Critical || summary.CRITICAL || 0;
                const high = summary.High || summary.HIGH || 0;

                return (
                  <div
                    key={scan.id}
                    style={{
                      background: 'rgba(255, 255, 255, 0.02)',
                      border: '1px solid rgba(255, 255, 255, 0.06)',
                      borderRadius: '12px',
                      padding: '16px 20px',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between'
                    }}
                  >
                    <div>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '10px', marginBottom: '4px' }}>
                        <span style={{ fontWeight: '700', color: '#f8fafc', fontSize: '15px' }}>
                          {scan.target_url}
                        </span>
                        <span style={{
                          fontSize: '11px',
                          fontWeight: '700',
                          padding: '2px 8px',
                          borderRadius: '10px',
                          background: scan.scan_type === 'deep' ? 'rgba(108, 92, 231, 0.2)' : 'rgba(0, 206, 201, 0.2)',
                          color: scan.scan_type === 'deep' ? '#a29bfe' : '#00cec9',
                          textTransform: 'uppercase'
                        }}>
                          {scan.scan_type}
                        </span>
                      </div>

                      <div style={{ fontSize: '13px', color: '#64748b', display: 'flex', alignItems: 'center', gap: '12px' }}>
                        <span style={{ display: 'flex', alignItems: 'center', gap: '4px' }}>
                          <Clock size={14} /> {scan.created_at ? new Date(scan.created_at).toLocaleString() : (scan.timestamp ? new Date(scan.timestamp).toLocaleString() : 'Recent')}
                        </span>
                        <span>•</span>
                        <span>
                          Critical: <strong style={{ color: crit > 0 ? '#ff4757' : '#94a3b8' }}>{crit}</strong> | High: <strong style={{ color: high > 0 ? '#ff7f50' : '#94a3b8' }}>{high}</strong>
                        </span>
                      </div>
                    </div>

                    <Link
                      to={`/report/${scan.id}`}
                      className="btn-secondary"
                      style={{ textDecoration: 'none', padding: '8px 16px', fontSize: '13px' }}
                    >
                      <Eye size={16} />
                      View Report
                    </Link>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

export default Dashboard;
