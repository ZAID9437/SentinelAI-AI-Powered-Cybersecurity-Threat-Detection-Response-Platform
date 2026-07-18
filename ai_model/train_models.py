import os
import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import Pipeline
import joblib

# Ensure output directory exists
os.makedirs(os.path.dirname(__file__), exist_ok=True)

# -------------------------------------------------------------------------
# 1. URL Phishing Detector (Feature-based Logistic Regression)
# -------------------------------------------------------------------------

def extract_url_features(url):
    """
    Extracts numerical features from a URL for machine learning.
    """
    url = str(url).lower()
    features = {
        'length': len(url),
        'qty_dot': url.count('.'),
        'qty_slash': url.count('/'),
        'qty_hyphen': url.count('-'),
        'has_at_symbol': 1 if '@' in url else 0,
        'has_ip': 1 if any(part.isdigit() for part in url.split('.')) and len(url.split('.')) >= 4 else 0,
        'has_sus_keyword': 0
    }
    
    sus_keywords = ['login', 'verify', 'account', 'secure', 'banking', 'paypal', 'signin', 'update', 'free', 'giftcard', 'billing', 'ebay', 'amazon', 'netflix']
    for keyword in sus_keywords:
        if keyword in url:
            features['has_sus_keyword'] += 1
            
    return features

def generate_url_dataset():
    # Synthetic malicious and safe URLs
    malicious_urls = [
        "http://paypal-verify-account-update.com/login",
        "https://secure-login-netflix.security-verify.net",
        "http://192.168.1.102/bank/login.html",
        "http://verify-my-amazon-billing.com/signin",
        "https://update-info-chase-online.info/verify",
        "http://free-giftcard-giveaway.xyz/claim",
        "http://ebay-resolution-center.support-desk.com",
        "http://signin-google-account-recovery.com",
        "https://bankofamerica-alert-security.com",
        "http://microsoft-outlook-webmail-update.com",
        "http://appleid-verification-support.org/login",
        "https://billing-suspended-warning.com/update",
        "http://runscape-double-xp.xyz/forum",
        "http://get-rich-quick.net/signup",
        "https://steamcommunity-trade-offer.link"
    ]
    
    safe_urls = [
        "https://www.google.com",
        "https://github.com/trending",
        "https://www.wikipedia.org",
        "https://stackoverflow.com/questions",
        "https://medium.com/topic/technology",
        "https://www.nytimes.com",
        "https://www.microsoft.com/en-us",
        "https://www.amazon.com/gp/goldbox",
        "https://reddit.com/r/python",
        "https://www.netflix.com/browse",
        "https://www.paypal.com/myaccount/summary",
        "https://docs.github.com",
        "https://www.linkedin.com/feed",
        "https://youtube.com",
        "https://vercel.com/dashboard"
    ]
    
    data = []
    # Labels: 1 = Malicious, 0 = Safe
    for url in malicious_urls:
        feats = extract_url_features(url)
        feats['url'] = url
        feats['label'] = 1
        data.append(feats)
        
    for url in safe_urls:
        feats = extract_url_features(url)
        feats['url'] = url
        feats['label'] = 0
        data.append(feats)
        
    # Duplicate data slightly to provide a dataset of reasonable size for ML training
    data = data * 5
    return pd.DataFrame(data)

def train_url_model():
    print("Generating URL dataset...")
    df = generate_url_dataset()
    
    feature_cols = ['length', 'qty_dot', 'qty_slash', 'qty_hyphen', 'has_at_symbol', 'has_ip', 'has_sus_keyword']
    X = df[feature_cols]
    y = df['label']
    
    print("Training URL Logistic Regression Model...")
    model = LogisticRegression(C=1.0, max_iter=200)
    model.fit(X, y)
    
    # Save the model and feature names
    model_data = {
        'model': model,
        'features': feature_cols,
        'coefficients': model.coef_[0],
        'intercept': model.intercept_[0]
    }
    
    joblib.dump(model_data, os.path.join(os.path.dirname(__file__), 'url_model.joblib'))
    print("URL model trained and saved.")
    
# -------------------------------------------------------------------------
# 2. Email Phishing Detector (TF-IDF + Naive Bayes Classifier)
# -------------------------------------------------------------------------

def generate_email_dataset():
    # 1 = Phishing, 0 = Safe
    emails = [
        # Phishing
        ("URGENT: Your bank account has been locked. Verify identity now to prevent deletion. Click link.", 1),
        ("You have won a free Walmart $1000 gift card! Click here to redeem your prize immediately.", 1),
        ("Security Alert: We detected suspicious sign in on your account from China. Confirm credentials.", 1),
        ("Dear employee, please review the attached updated salary invoice spreadsheet and sign in.", 1),
        ("Action Required: Complete your Google Account security update by clicking this verification link.", 1),
        ("Invoice payment is overdue. Please click below to download your invoice and pay.", 1),
        ("Confirm your PayPal security details today, otherwise your account limit will be restricted.", 1),
        ("Your package delivery is pending address confirmation. Verify details by clicking here.", 1),
        ("Urgent notice: Update your Netflix billing information to resume streaming.", 1),
        ("Hi, your password will expire in 24 hours. Reset it using the link below.", 1),
        
        # Safe
        ("Are we still meeting for lunch tomorrow at 12:30 PM? Let me know.", 0),
        ("Here is the monthly project update presentation. Please let me know if you have feedback.", 0),
        ("Hi team, I have pushed the bug fix to main. The CI build is green.", 0),
        ("Can we reschedule our sync to next Monday morning? I have a conflict.", 0),
        ("Thank you for your order! Your receipt is attached and shipping details are below.", 0),
        ("Please review this draft of the newsletter before we send it to subscribers.", 0),
        ("Let's grab coffee next week to discuss your career progression and goals.", 0),
        ("Your subscription renewal notice: No action is required. Your card will be charged.", 0),
        ("The quarterly engineering all-hands slides are now uploaded to the drive.", 0),
        ("Hey, did you watch the latest tech video? It had some great tips.", 0)
    ]
    
    # Expand slightly
    emails = emails * 5
    texts = [item[0] for item in emails]
    labels = [item[1] for item in emails]
    return texts, labels

def train_email_model():
    print("Generating Email dataset...")
    texts, labels = generate_email_dataset()
    
    print("Training Email TF-IDF Vectorizer + Naive Bayes Pipeline...")
    pipeline = Pipeline([
        ('vectorizer', TfidfVectorizer(stop_words='english', lowercase=True)),
        ('classifier', MultinomialNB())
    ])
    
    pipeline.fit(texts, labels)
    
    # Save the pipeline
    joblib.dump(pipeline, os.path.join(os.path.dirname(__file__), 'email_model.joblib'))
    print("Email model trained and saved.")

if __name__ == "__main__":
    train_url_model()
    train_email_model()
    print("AI Model Training Completed successfully.")
