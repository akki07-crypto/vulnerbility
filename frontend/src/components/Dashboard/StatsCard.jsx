import React from 'react';

const StatsCard = ({ title, value, icon: Icon, color = '#6c5ce7', subtitle }) => {
  return (
    <div className="glass-card" style={{
      padding: '24px',
      position: 'relative',
      overflow: 'hidden',
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'space-between'
    }}>
      {/* Background radial glow */}
      <div style={{
        position: 'absolute',
        right: '-20px',
        bottom: '-20px',
        width: '100px',
        height: '100px',
        borderRadius: '50%',
        background: color,
        opacity: 0.15,
        filter: 'blur(20px)',
        pointerEvents: 'none'
      }} />

      <div>
        <div style={{ fontSize: '13px', fontWeight: '600', color: '#94a3b8', textTransform: 'uppercase', letterSpacing: '0.05em', marginBottom: '6px' }}>
          {title}
        </div>
        <div style={{ fontSize: '32px', fontWeight: '800', color: '#f8fafc', lineHeight: 1 }}>
          {value}
        </div>
        {subtitle && (
          <div style={{ fontSize: '12px', color: '#64748b', marginTop: '6px' }}>
            {subtitle}
          </div>
        )}
      </div>

      <div style={{
        width: '52px',
        height: '52px',
        borderRadius: '14px',
        background: `${color}20`,
        border: `1px solid ${color}40`,
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center'
      }}>
        {Icon && <Icon size={26} color={color} />}
      </div>
    </div>
  );
};

export default StatsCard;
