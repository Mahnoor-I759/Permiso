"""Exercise the demo widgets and compare their output with the expected fixture scores."""
from pathlib import Path

from streamlit.testing.v1 import AppTest

app = AppTest.from_file(str(Path(__file__).with_name("streamlit_app.py")), default_timeout=120)
app.run()
assert not app.exception
app.button[2].click().run()
assert app.warning and not app.exception
for index, score, priority in ((0, "0.0 / 100", "Low"), (1, "77.1 / 100", "High")):
    app.button[index].click().run()
    assert app.text_area[0].value and app.text_area[1].value
    app.button[2].click().run()
    assert not app.exception and not app.error
    assert app.metric[0].value == score
    output = "\n".join(item.value for item in app.markdown)
    assert priority in output
    if priority == "Low":
        assert app.success
    else:
        assert "Read contacts" in output and "Microphone" in output
        assert "18.9%" in output and "49.5%" in output
    print(priority, score)
app.text_area[0].set_value("Show the local forecast and radar.")
app.text_area[1].set_value("android.permission.READ_SMS, ???")
app.button[2].click().run()
assert not app.exception and not app.metric and app.info
assert [item.value for item in app.text] == ["android.permission.READ_SMS", "???"]
print("Blank fields, both demo reports, and pasted unsupported permissions passed.")

