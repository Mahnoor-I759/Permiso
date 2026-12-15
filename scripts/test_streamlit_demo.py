"""Exercise the demo widgets and compare their output with the expected fixture scores."""
from pathlib import Path

from streamlit.testing.v1 import AppTest

app = AppTest.from_file(str(Path(__file__).with_name("streamlit_app.py")), default_timeout=120)
app.run()
assert not app.exception
app.button(key="run_review").click().run()
assert app.warning and not app.exception
for index, score, priority, verdict in (
    (0, "0.0 / 100", "Low", "Approve"),
    (1, "77.1 / 100", "High", "Block"),
):
    app.button[index].click().run()
    assert app.text_area[0].value and app.text_area[1].value
    app.button(key="run_review").click().run()
    assert not app.exception and not app.error
    assert any(score in str(chart.proto) for chart in app.get("vega_lite_chart"))
    assert app.dataframe[0].value["Capability"].tolist()[0] == "Camera"
    output = "\n".join(item.value for item in app.markdown)
    assert f"{priority} permission mismatch" in output
    assert f"[{verdict}]" in output
    assert app.get("download_button")[0].label == "Download report (JSON)"
    assert not app.checkbox and len(app.text_area) == 2
    if priority == "Low":
        assert app.success
    else:
        assert "Read contacts" in output and "Microphone" in output
        assert "18.9%" in output and "49.5%" in output
    print(priority, score)
app.text_area[0].set_value("Show the local forecast and radar.")
app.text_area[1].set_value("android.permission.READ_SMS, ???")
app.button(key="run_review").click().run()
assert not app.exception and any("Mismatch score unavailable" in item.value for item in app.info)
assert [item.value for item in app.text] == ["android.permission.READ_SMS", "???"]
assert any("[Review]" in item.value for item in app.markdown)
print("Blank fields, both demo reports, and pasted unsupported permissions passed.")

app.button_group[0].set_value("Evaluation").run()
assert not app.exception
assert {metric.label: metric.value for metric in app.metric} == {
    "Precision": "96.5%", "Recall": "65.1%", "F1": "77.7%",
}
assert app.get("vega_lite_chart")
print("Evaluation displays the saved pilot metrics.")
