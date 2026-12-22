
from detection.url_analyzer import analyze_url
from message_detection.message_analyzer import analyze_message_combined


# Temporary conversation state.
# Later, we can replace this with persistent storage.
user_states = {}


def get_menu():
    return """
🛡️ Welcome to ScamShield!
Your Family Cyber Safety Assistant.

How can I help you today?

1. Check a suspicious message
2. Check a website link
3. Learn about online scams

Reply with 1, 2, or 3.

Type MENU anytime to return here.
"""


def get_education_menu():
    return """
📚 Scam Awareness Centre

Choose a topic:

1. OTP and banking scams
2. Fake prizes and job offers
3. Phishing links

Type MENU to return to the main menu.
"""


def get_education(topic):
    lessons = {
        "1": """
🔐 OTP and Banking Safety

• Never share your OTP or PIN.
• Banks should not ask for your password through chat.
• Be cautious of urgent account verification requests.
• Contact your bank through its official contact details.

Remember: Never share confidential banking information.
""",
        "2": """
🎁 Fake Prize and Job Scams

• Be careful with unexpected prize announcements.
• Do not pay fees to claim an unexpected reward.
• Verify job offers through the company's official website.
• Be suspicious of offers that promise unrealistic rewards.

Remember: Verify before paying or sharing information.
""",
        "3": """
🔗 Phishing Link Safety

• Check the website address carefully.
• Be cautious of unexpected login or payment links.
• Do not enter passwords or banking information on suspicious websites.
• Visit important services using their official website or app.

Remember: ScamShield provides an experimental assessment,
not a guarantee that a website is safe.
"""
    }

    return lessons.get(topic, "Please choose a valid topic.")


def analyze_parent_message(text):
    data = analyze_message_combined(text)

    indicators = data.get("detected_indicators", [])
    indicators_text = "\n".join(
        f"• {item}" for item in indicators
    ) if indicators else "No known warning indicators detected."

    return f"""
🛡️ SCAMSHIELD MESSAGE REPORT

Assessment: {data.get('final_risk', 'Unknown')}

Rule-based assessment: {data.get('rule_based_risk', 'Unknown')}

ML prediction: {data.get('ml_prediction', 'Unknown')}

Detected indicators:
{indicators_text}

⚠️ Safety advice:
Do not share OTPs, passwords, or banking details
with unverified people.

{data.get('notice', '')}
"""


def analyze_parent_url(url):
    data = analyze_url(url)

    return f"""
🔗 SCAMSHIELD LINK REPORT

Website: {data.get('url', url)}

Domain: {data.get('domain', 'Unknown')}

Assessment: {data.get('risk', 'Unknown')}

ML prediction: {data.get('ml_prediction', 'Unknown')}

Phishing probability:
{data.get('phishing_probability', 0) * 100:.2f}%

⚠️ Safety advice:
Do not enter personal or banking information
unless you have independently verified the website.

{data.get('notice', '')}
"""


def handle_chat_message(sender, text):
    text = text.strip()
    choice = text.lower()

    if not text:
        return "Please send a message or type MENU."

    if choice in ["menu", "hi", "hello", "start"]:
        user_states.pop(sender, None)
        return get_menu()

    state = user_states.get(sender)

    if state == "await_message":
        user_states.pop(sender, None)
        return analyze_parent_message(text)

    if state == "await_url":
        user_states.pop(sender, None)

        if not text.lower().startswith(("http://", "https://")):
            return "Please provide a URL beginning with http:// or https://."

        return analyze_parent_url(text)

    if state == "await_education":
        user_states.pop(sender, None)
        return get_education(choice)

    if choice == "1":
        user_states[sender] = "await_message"
        return "Please paste the suspicious message you want ScamShield to analyze."

    if choice == "2":
        user_states[sender] = "await_url"
        return "Please send the website URL you want ScamShield to assess."

    if choice == "3":
        user_states[sender] = "await_education"
        return get_education_menu()

    return get_menu()
