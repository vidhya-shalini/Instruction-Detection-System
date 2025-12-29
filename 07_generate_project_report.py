import os
import pandas as pd
import joblib
from datetime import datetime
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score

# Try to use reportlab for PDF; fall back to Excel if not available
try:
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import inch
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    from reportlab.lib import colors
    HAS_REPORTLAB = True
except ImportError:
    HAS_REPORTLAB = False
    print("[WARN] reportlab not installed. Only CSV/Excel will be generated.")


def load_preprocessing_info(report_data):
    try:
        X_train = pd.read_csv("data/X_train.csv")
        X_test = pd.read_csv("data/X_test.csv")
        y_train = pd.read_csv("data/y_train.csv").squeeze()
        y_test = pd.read_csv("data/y_test.csv").squeeze()

        report_data["Preprocessing"] = {
            "Train samples": len(X_train),
            "Test samples": len(X_test),
            "Total features": X_train.shape[1],
            "Benign (train)": int((y_train == 0).sum()),
            "Attack (train)": int((y_train == 1).sum()),
            "Benign (test)": int((y_test == 0).sum()),
            "Attack (test)": int((y_test == 1).sum()),
        }
        print("[OK] Preprocessing data loaded.")
        return X_test, y_test
    except Exception as e:
        print(f"[WARN] Could not load preprocessing data: {e}")
        report_data["Preprocessing"] = {"Status": "Data not found"}
        return None, None


def load_ml_baseline(report_data, X_test, y_test):
    if X_test is None or y_test is None:
        report_data["Baseline ML (RandomForest)"] = {"Status": "Missing X_test/y_test"}
        return

    try:
        rf = joblib.load("models/rf_baseline.pkl")
        y_pred_ml = rf.predict(X_test)

        report_data["Baseline ML (RandomForest)"] = {
            "Accuracy": accuracy_score(y_test, y_pred_ml),
            "Precision": precision_score(y_test, y_pred_ml, zero_division=0),
            "Recall": recall_score(y_test, y_pred_ml, zero_division=0),
            "F1-score": f1_score(y_test, y_pred_ml, zero_division=0),
        }
        print("[OK] ML baseline metrics loaded.")
    except Exception as e:
        print(f"[WARN] Could not load ML baseline: {e}")
        report_data["Baseline ML (RandomForest)"] = {"Status": "Model not found"}


def load_hybrid_alerts(report_data):
    try:
        alerts_path = "logs/hybrid_alerts_sample.csv"
        alerts = pd.read_csv(alerts_path)

        report_data["Hybrid IDS Results"] = {
            "Total alerts generated": len(alerts),
            "Mean risk score": float(alerts["risk"].mean()),
            "Max risk score": float(alerts["risk"].max()),
            "Min risk score": float(alerts["risk"].min()),
        }
        print("[OK] Hybrid alerts loaded.")
    except Exception as e:
        print(f"[WARN] Could not load hybrid alerts: {e}")
        report_data["Hybrid IDS Results"] = {"Status": "Alerts not found"}


def load_explanations(report_data):
    try:
        explanations_path = "logs/hybrid_alerts_with_explanations.csv"
        explanations = pd.read_csv(explanations_path)

        sample_reason = (
            explanations.loc[0, "reason_text"][:150]
            if len(explanations) > 0 and "reason_text" in explanations.columns
            else "N/A"
        )

        report_data["Explainability"] = {
            "Alerts with explanations": len(explanations),
            "Sample alert explanation": sample_reason,
        }
        print("[OK] Explanations loaded.")
    except Exception as e:
        print(f"[WARN] Could not load explanations: {e}")
        report_data["Explainability"] = {"Status": "Explanations not found"}


def load_feedback(report_data):
    try:
        feedback_path = "logs/feedback_log.csv"
        feedback = pd.read_csv(feedback_path)

        true_count = int((feedback["user_feedback"] == "T").sum())
        false_count = int((feedback["user_feedback"] == "F").sum())

        report_data["Feedback Loop"] = {
            "Total feedback entries": len(feedback),
            "Marked as True Attack": true_count,
            "Marked as False Positive": false_count,
        }
        print("[OK] Feedback loaded.")
    except Exception as e:
        print(f"[WARN] Could not load feedback: {e}")
        report_data["Feedback Loop"] = {"Status": "Feedback not found"}


def generate_csv_summary(report_data):
    os.makedirs("logs", exist_ok=True)
    report_df = pd.DataFrame(report_data).T
    csv_path = "logs/Project_Report_Summary.csv"
    report_df.to_csv(csv_path)
    print(f"[OK] CSV report saved to {csv_path}")
    return report_df, csv_path


def generate_pdf(report_data):
    if not HAS_REPORTLAB:
        return None

    try:
        pdf_path = "logs/Hybrid_IDS_Project_Report.pdf"

        doc = SimpleDocTemplate(pdf_path, pagesize=letter)
        story = []
        styles = getSampleStyleSheet()

        title_style = ParagraphStyle(
            'CustomTitle',
            parent=styles['Heading1'],
            fontSize=22,
            textColor=colors.HexColor('#0066cc'),
            spaceAfter=24,
            alignment=1
        )

        story.append(Paragraph("Hybrid ML-IDS Project Report", title_style))
        story.append(Spacer(1, 0.2 * inch))

        story.append(
            Paragraph(
                f"<b>Generated:</b> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
                styles['Normal']
            )
        )
        story.append(Spacer(1, 0.2 * inch))

        story.append(Paragraph("<b>Project Overview</b>", styles['Heading2']))
        overview_text = """
        This document summarizes the results of a <b>Hybrid Intrusion Detection System (IDS)</b> that combines
        machine learning (RandomForest) with rule-based detection. The system generates explainable alerts and
        supports interactive feedback to tune detection thresholds over time.
        """
        story.append(Paragraph(overview_text, styles['Normal']))
        story.append(Spacer(1, 0.2 * inch))

        story.append(Paragraph("<b>Results Summary</b>", styles['Heading2']))

        table_data = [["Stage", "Metric", "Value"]]
        for stage, metrics in report_data.items():
            for metric, value in metrics.items():
                if isinstance(value, float):
                    value_str = f"{value:.4f}"
                else:
                    value_str = str(value)[:80]
                table_data.append([stage, metric, value_str])

        table = Table(table_data, colWidths=[2.2 * inch, 2.2 * inch, 2.2 * inch])
        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#0066cc')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 11),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 10),
            ('BACKGROUND', (0, 1), (-1, -1), colors.whitesmoke),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
        ]))
        story.append(table)
        story.append(Spacer(1, 0.3 * inch))

        story.append(Paragraph("<b>Key Innovations</b>", styles['Heading2']))
        novelty_text = """
        <b>1. Hybrid Detection:</b> Combines ML (RandomForest) with rule-based detection to reduce false positives while 
        keeping high recall.<br/>
        <b>2. Encrypted Traffic Support:</b> Uses flow-level features only, suitable for encrypted traffic (HTTPS, VPN).<br/>
        <b>3. Explainable Alerts:</b> Each alert includes a risk score, top contributing features, and a human-readable reason.<br/>
        <b>4. Interactive Feedback Loop:</b> Analyst labels (True/False Positive) are used to tune detection thresholds.<br/>
        <b>5. Lab-friendly Dashboard:</b> Lightweight Streamlit UI for monitoring and feedback in small networks.
        """
        story.append(Paragraph(novelty_text, styles['Normal']))
        story.append(Spacer(1, 0.2 * inch))

        story.append(Paragraph(
            "<i>For full details, refer to the project source code and documentation.</i>",
            styles['Normal']
        ))

        doc.build(story)
        print(f"[OK] PDF report saved to {pdf_path}")
        return pdf_path
    except Exception as e:
        print(f"[WARN] Could not generate PDF: {e}")
        return None


def generate_excel(report_data):
    try:
        excel_path = "logs/Hybrid_IDS_Project_Report.xlsx"
        report_df = pd.DataFrame(report_data).T

        with pd.ExcelWriter(excel_path, engine="openpyxl") as writer:
            report_df.to_excel(writer, sheet_name="Summary")

            if os.path.exists("logs/hybrid_alerts_sample.csv"):
                alerts = pd.read_csv("logs/hybrid_alerts_sample.csv")
                alerts.head(200).to_excel(writer, sheet_name="Alerts_Sample", index=False)

            if os.path.exists("logs/hybrid_alerts_with_explanations.csv"):
                explanations = pd.read_csv("logs/hybrid_alerts_with_explanations.csv")
                explanations.head(200).to_excel(writer, sheet_name="Explanations_Sample", index=False)

            if os.path.exists("logs/feedback_log.csv"):
                feedback = pd.read_csv("logs/feedback_log.csv")
                feedback.to_excel(writer, sheet_name="Feedback_Log", index=False)

        print(f"[OK] Excel report saved to {excel_path}")
        return excel_path
    except Exception as e:
        print(f"[WARN] Could not generate Excel: {e}")
        return None


def main():
    print("[INFO] Generating comprehensive project report...")
    print("[INFO] Timestamp:", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

    os.makedirs("logs", exist_ok=True)

    report_data = {}

    X_test, y_test = load_preprocessing_info(report_data)
    load_ml_baseline(report_data, X_test, y_test)
    load_hybrid_alerts(report_data)
    load_explanations(report_data)
    load_feedback(report_data)

    report_df, csv_path = generate_csv_summary(report_data)
    print("\n" + "=" * 60)
    print("PROJECT RESULTS SUMMARY")
    print("=" * 60)
    print(report_df.to_string())
    print("=" * 60 + "\n")

    pdf_path = generate_pdf(report_data)
    excel_path = generate_excel(report_data)

    print("[DONE] Report generation completed!")
    return {
        "csv": csv_path,
        "pdf": pdf_path,
        "excel": excel_path,
    }


if __name__ == "__main__":
    main()
