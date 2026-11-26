import os
import csv
import io
import uuid
import logging
from datetime import datetime, timezone
from typing import Dict, Any, Optional
from sqlalchemy.orm import Session
from app.core.config import settings
from app.models.entities import (
    NetworkFlow, SecurityAlert, PcapFile, CaptureSession
)
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors

logger = logging.getLogger(__name__)

class ReportGenerator:
    @staticmethod
    def generate_csv_report(db: Session, pcap_file_id: Optional[int] = None) -> str:
        report_id = f"report_{uuid.uuid4().hex[:8]}"
        filename = f"{report_id}.csv"
        file_path = os.path.join(settings.REPORTS_STORAGE_DIR, filename)

        flows_query = db.query(NetworkFlow)
        alerts_query = db.query(SecurityAlert)

        if pcap_file_id:
            flows_query = flows_query.filter(NetworkFlow.pcap_file_id == pcap_file_id)
            alerts_query = alerts_query.filter(SecurityAlert.pcap_file_id == pcap_file_id)

        flows = flows_query.all()
        alerts = alerts_query.all()

        with open(file_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            # Metadata
            writer.writerow(["# NetPulse Security Analytics Report"])
            writer.writerow(["# Generated At", datetime.now(timezone.utc).isoformat()])
            writer.writerow([])
            
            # Alerts section
            writer.writerow(["--- SECURITY ALERTS ---"])
            writer.writerow(["Alert ID", "Severity", "Detection Type", "Title", "Source IP", "Destination IP", "Status", "Timestamp"])
            for a in alerts:
                writer.writerow([
                    a.alert_id, a.severity.value if hasattr(a.severity, "value") else a.severity,
                    a.detection_type, a.title, a.src_ip or "N/A", a.dst_ip or "N/A",
                    a.status.value if hasattr(a.status, "value") else a.status, a.timestamp
                ])
            writer.writerow([])

            # Flows section
            writer.writerow(["--- NETWORK FLOWS ---"])
            writer.writerow(["Flow ID", "Source IP", "Destination IP", "Src Port", "Dst Port", "Protocol", "Packets", "Bytes", "Duration (s)", "TCP Flags"])
            for fl in flows:
                writer.writerow([
                    fl.flow_id, fl.src_ip, fl.dst_ip, fl.src_port or 0, fl.dst_port or 0,
                    fl.protocol, fl.packet_count, fl.byte_count, fl.duration_sec, fl.tcp_flags_summary
                ])

        return file_path

    @staticmethod
    def generate_pdf_report(db: Session, title: str = "Network Security Analytics Report", pcap_file_id: Optional[int] = None) -> str:
        report_id = f"report_{uuid.uuid4().hex[:8]}"
        filename = f"{report_id}.pdf"
        file_path = os.path.join(settings.REPORTS_STORAGE_DIR, filename)

        flows_query = db.query(NetworkFlow)
        alerts_query = db.query(SecurityAlert)
        if pcap_file_id:
            flows_query = flows_query.filter(NetworkFlow.pcap_file_id == pcap_file_id)
            alerts_query = alerts_query.filter(SecurityAlert.pcap_file_id == pcap_file_id)

        flows = flows_query.all()
        alerts = alerts_query.all()

        doc = SimpleDocTemplate(file_path, pagesize=letter, rightMargin=36, leftMargin=36, topMargin=36, bottomMargin=36)
        styles = getSampleStyleSheet()

        title_style = ParagraphStyle(
            'ReportTitle',
            parent=styles['Heading1'],
            fontSize=20,
            leading=24,
            textColor=colors.HexColor('#0f172a'),
            spaceAfter=12
        )
        subtitle_style = ParagraphStyle(
            'ReportSubtitle',
            parent=styles['Normal'],
            fontSize=10,
            textColor=colors.HexColor('#64748b'),
            spaceAfter=18
        )
        h2_style = ParagraphStyle(
            'Heading2Custom',
            parent=styles['Heading2'],
            fontSize=14,
            leading=18,
            textColor=colors.HexColor('#1e293b'),
            spaceBefore=14,
            spaceAfter=8
        )

        elements = []
        elements.append(Paragraph(f"<b>{title}</b>", title_style))
        elements.append(Paragraph(f"Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')} | NetPulse SOC Engine", subtitle_style))
        elements.append(Spacer(1, 10))

        # Executive Summary Table
        total_packets = sum(f.packet_count for f in flows)
        total_bytes = sum(f.byte_count for f in flows)
        summary_data = [
            ["Metric", "Value"],
            ["Total Flows Analyzed", str(len(flows))],
            ["Total Captured Packets", f"{total_packets:,}"],
            ["Total Captured Volume", f"{total_bytes / (1024*1024):.2f} MB"],
            ["Total Security Alerts", str(len(alerts))],
            ["Critical / High Severity Alerts", str(sum(1 for a in alerts if str(a.severity) in ("CRITICAL", "HIGH")))]
        ]
        t_summary = Table(summary_data, colWidths=[200, 300])
        t_summary.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#0284c7')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 6),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#cbd5e1')),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f8fafc')])
        ]))
        elements.append(t_summary)
        elements.append(Spacer(1, 15))

        # Security Alerts Section
        elements.append(Paragraph("<b>Security Incident & Anomaly Detections</b>", h2_style))
        if alerts:
            alert_table_data = [["ID", "Severity", "Type", "Source IP", "Status"]]
            for a in alerts[:15]:  # Top 15 alerts in PDF
                sev = a.severity.value if hasattr(a.severity, "value") else str(a.severity)
                st = a.status.value if hasattr(a.status, "value") else str(a.status)
                alert_table_data.append([
                    a.alert_id, sev, a.detection_type, a.src_ip or "N/A", st
                ])
            t_alerts = Table(alert_table_data, colWidths=[90, 80, 150, 100, 80])
            t_alerts.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#dc2626')),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('BOTTOMPADDING', (0, 0), (-1, 0), 5),
                ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#fca5a5')),
                ('FONTSIZE', (0, 1), (-1, -1), 8),
                ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#fff1f2')])
            ]))
            elements.append(t_alerts)
        else:
            elements.append(Paragraph("No security anomalies detected in this traffic slice.", subtitle_style))

        elements.append(Spacer(1, 15))

        # Flow Sample Section
        elements.append(Paragraph("<b>Network Flow Records Sample</b>", h2_style))
        if flows:
            flow_table_data = [["Source IP:Port", "Dest IP:Port", "Proto", "Packets", "Bytes"]]
            for fl in flows[:15]:
                flow_table_data.append([
                    f"{fl.src_ip}:{fl.src_port or 0}",
                    f"{fl.dst_ip}:{fl.dst_port or 0}",
                    fl.protocol,
                    str(fl.packet_count),
                    f"{fl.byte_count:,}"
                ])
            t_flows = Table(flow_table_data, colWidths=[150, 150, 60, 60, 80])
            t_flows.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#334155')),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('BOTTOMPADDING', (0, 0), (-1, 0), 5),
                ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#cbd5e1')),
                ('FONTSIZE', (0, 1), (-1, -1), 8),
                ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f8fafc')])
            ]))
            elements.append(t_flows)

        doc.build(elements)
        return file_path

report_generator = ReportGenerator()
