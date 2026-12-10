
from ml.predict import predict_url_trust
from ml.train import train_model


def test_model_training_and_prediction():
    # Train a test model without changing the production registry.
    meta = train_model(
        seed=42,
        version="v1.0.0-test",
        update_registry=False,
    )

    assert meta["metrics"]["f1_score"] >= 0.8

    safe_res = predict_url_trust("https://www.mit.edu")
    assert safe_res["classification"] == "Low risk based on available checks"

    threat_res = predict_url_trust(
        "https://www.paypa1-security-center.com/signin/confirm?token=a8f92d1c"
    )

    assert threat_res["classification"] in (
        "Known malicious according to threat data",
        "Suspicious",
    )
