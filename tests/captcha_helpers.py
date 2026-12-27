"""Capture the server-generated expected answer strictly in the test process."""
from unittest.mock import patch
from src.nexora import captcha

def challenge(client):
    original=captcha.build_challenge
    answers=[]
    def build():
        result=original()
        answers.append(sorted(result[2]))
        return result
    with patch("src.nexora.captcha.build_challenge",side_effect=build):
        response=client.post("/api/v1/auth/captcha")
    assert response.status_code==200,response.text
    data=response.json()
    assert set(data)=={"id","prompt","images","expires_in"} and len(data["images"])==9
    return dict(captcha_id=data["id"],captcha_selection=answers[0])
