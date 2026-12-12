from sklearn.ensemble import RandomForestClassifier
import pandas as pd


def build_model():

    dataset = pd.DataFrame({

        "cwe_count": [
            0, 1, 1, 2, 2,
            3, 3, 4, 4, 5, 6
        ],

        "risk": [
            "SAFE",
            "LOW",
            "LOW",
            "MEDIUM",
            "MEDIUM",
            "HIGH",
            "HIGH",
            "CRITICAL",
            "CRITICAL",
            "CRITICAL",
            "CRITICAL"
        ]

    })

    X = dataset[["cwe_count"]]
    y = dataset["risk"]

    model = RandomForestClassifier(
        n_estimators=100,
        random_state=42
    )

    model.fit(X, y)

    return model


model = build_model()


def predict_project_risk(cwe_count):

    try:

        prediction = model.predict(
            [[cwe_count]]
        )

        return prediction[0]

    except Exception:

        return "UNKNOWN"


# =====================================================
# 🎓 Academic Security Evaluation
# =====================================================

def calculate_security_score(cwe_count):

    score = max(0, min(100, 100 - (cwe_count * 10)))

    if score >= 90:
        grade = "Excellent"

    elif score >= 75:
        grade = "Good"

    elif score >= 60:
        grade = "Average"

    else:
        grade = "Poor"

    return {
        "score": score,
        "grade": grade
    }
