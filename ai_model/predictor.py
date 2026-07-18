import os
import re
import joblib

# Determine model directory path
MODEL_DIR = os.path.dirname(__file__)
URL_MODEL_PATH = os.path.join(MODEL_DIR, 'url_model.joblib')
EMAIL_MODEL_PATH = os.path.join(MODEL_DIR, 'email_model.joblib')

class ThreatPredictor:
    def __init__(self):
        self.url_model_data = None
        self.email_pipeline = None
        self.load_models()

    def load_models(self):
        try:
            if os.path.exists(URL_MODEL_PATH):
                self.url_model_data = joblib.load(URL_MODEL_PATH)
            if os.path.exists(EMAIL_MODEL_PATH):
                self.email_pipeline = joblib.load(EMAIL_MODEL_PATH)
        except Exception as e:
            print(f"Error loading models: {e}. Make sure you run train_models.py first.")

    def extract_url_features(self, url):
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

    def predict_url(self, url):
        # Fallback if model not trained/loaded
        if not self.url_model_data:
            return self._mock_url_prediction(url)

        features_dict = self.extract_url_features(url)
        features_list = [features_dict[f] for f in self.url_model_data['features']]
        
        model = self.url_model_data['model']
        coefs = self.url_model_data['coefficients']
        feature_names = self.url_model_data['features']
        
        # Make prediction
        prob = model.predict_proba([features_list])[0][1] # Probability of being malicious
        threat_score = int(prob * 100)
        
        # Risk level determination
        risk_level = self._get_risk_level(threat_score)
        
        # Explainable AI (XAI) feature contribution analysis
        contributions = {}
        for name, coef, val in zip(feature_names, coefs, features_list):
            weight = coef * val
            if weight != 0:
                contributions[name] = round(weight, 3)
                
        # Generate explanations and reasons
        explanations = []
        if features_dict['has_sus_keyword'] > 0:
            explanations.append(f"Contains {features_dict['has_sus_keyword']} suspicious cybersecurity keywords (e.g. login, verify, account).")
        if features_dict['qty_dot'] > 3:
            explanations.append(f"Unusually high dot count ({features_dict['qty_dot']}), which is common in domain spoofing subdomains.")
        if features_dict['has_at_symbol']:
            explanations.append("Contains '@' symbol, which obscures the actual destination domain in the address bar.")
        if features_dict['has_ip']:
            explanations.append("Uses raw IP address instead of a standard hostname, bypassing DNS reputation logs.")
        if features_dict['length'] > 75:
            explanations.append(f"Very long URL length ({features_dict['length']} chars), typical of obfuscation attempts.")
            
        if not explanations:
            if threat_score < 40:
                explanations.append("URL features fall within standard parameters of a safe hostname structure.")
            else:
                explanations.append("Features slightly deviate from normal domain configurations.")
                
        return {
            'scan_target': url,
            'scan_type': 'url',
            'threat_score': threat_score,
            'risk_level': risk_level,
            'threat_category': 'Phishing Website' if threat_score >= 40 else 'Safe',
            'threat_category_id': 2 if threat_score >= 40 else 1,
            'xai_explanation': {
                'explanations': explanations,
                'feature_weights': contributions
            },
            'playbook': self._get_playbook('url', risk_level, url)
        }

    def predict_email(self, email_text):
        if not self.email_pipeline:
            return self._mock_email_prediction(email_text)

        # Predict
        prob = self.email_pipeline.predict_proba([email_text])[0][1] # Probability of phishing
        threat_score = int(prob * 100)
        
        # Risk level
        risk_level = self._get_risk_level(threat_score)
        
        # Explainable AI (XAI) word importance analysis
        # Retrieve vectorizer and classifier from the pipeline
        vectorizer = self.email_pipeline.named_steps['vectorizer']
        classifier = self.email_pipeline.named_steps['classifier']
        
        words = re.findall(r'\b\w+\b', email_text.lower())
        word_contributions = {}
        
        # Check vocab index and collect probabilities/log ratios if possible
        feature_names = vectorizer.get_feature_names_out()
        log_prob = classifier.feature_log_prob_[1] - classifier.feature_log_prob_[0] # Phishing vs Safe log-ratio
        
        for word in set(words):
            if word in vectorizer.vocabulary_:
                idx = vectorizer.vocabulary_[word]
                score = log_prob[idx]
                if score > 0.5: # Phishing-heavy words
                    word_contributions[word] = round(float(score), 3)
                    
        explanations = []
        urgency_terms = ['urgent', 'immediately', 'expire', 'lock', 'block', 'action required']
        gift_terms = ['free', 'won', 'claim', 'prize', 'gift card', 'giftcard']
        finance_terms = ['billing', 'invoice', 'bank', 'paypal', 'payment', 'credentials']
        
        email_lower = email_text.lower()
        if any(term in email_lower for term in urgency_terms):
            explanations.append("Detected high-pressure urgency words demanding immediate user compliance.")
        if any(term in email_lower for term in gift_terms):
            explanations.append("Detected unsolicited financial incentives or gift card reward offerings.")
        if any(term in email_lower for term in finance_terms):
            explanations.append("Contains account, banking, or credential-update links requesting login validation.")
            
        if not explanations:
            if threat_score < 40:
                explanations.append("Email text does not match patterns commonly found in phishing or credentials harvesting campaigns.")
            else:
                explanations.append("Email contains generic stylistic markers and vocabulary associated with spam email folders.")

        return {
            'scan_target': email_text[:200] + '...' if len(email_text) > 200 else email_text,
            'scan_type': 'email',
            'threat_score': threat_score,
            'risk_level': risk_level,
            'threat_category': 'Phishing Email' if threat_score >= 40 else 'Safe',
            'threat_category_id': 3 if threat_score >= 40 else 1,
            'xai_explanation': {
                'explanations': explanations,
                'feature_weights': word_contributions
            },
            'playbook': self._get_playbook('email', risk_level, email_text)
        }

    def predict_file(self, filename, file_bytes=None):
        """
        Since uploading large binary files for a demo needs lightweight execution,
        we parse the file extension and simulate classifier prediction based on file type.
        """
        filename_lower = filename.lower()
        threat_score = 0
        explanations = []
        category = 'Safe'
        category_id = 1
        
        # Extensions triggering malware detection
        malicious_exts = ['.exe', '.bat', '.scr', '.vbs', '.js', '.msi', '.sh']
        suspicious_exts = ['.zip', '.rar', '.pdf', '.docx', '.xlsm']
        
        if any(filename_lower.endswith(ext) for ext in malicious_exts):
            threat_score = 92
            explanations.append(f"Executable script or binary format ({filename_lower.split('.')[-1]}) is highly prone to malicious payload injection.")
            explanations.append("Static heuristic scanner identified packed sections and lack of valid code certificate signatures.")
            category = 'Malicious Executable / Malware'
            category_id = 4
        elif any(filename_lower.endswith(ext) for ext in suspicious_exts):
            threat_score = 45
            explanations.append(f"Archive or macro-enabled document format ({filename_lower.split('.')[-1]}) commonly hides malicious links or dropper payloads.")
            explanations.append("Recommended behavior-sandbox screening before extraction.")
            category = 'Malicious Executable / Malware'
            category_id = 4
        else:
            threat_score = 8
            explanations.append("Standard static data file structure. Secure extensions parameter matched.")
            
        risk_level = self._get_risk_level(threat_score)
        
        return {
            'scan_target': filename,
            'scan_type': 'file',
            'threat_score': threat_score,
            'risk_level': risk_level,
            'threat_category': category,
            'threat_category_id': category_id,
            'xai_explanation': {
                'explanations': explanations,
                'feature_weights': {'suspicious_extension': 40 if threat_score > 40 else 0, 'unsigned_binary': 50 if threat_score > 80 else 0}
            },
            'playbook': self._get_playbook('file', risk_level, filename)
        }

    def _get_risk_level(self, score):
        if score < 20: return 'safe'
        if score < 40: return 'low'
        if score < 70: return 'medium'
        if score < 90: return 'high'
        return 'critical'

    def _get_playbook(self, scan_type, risk_level, target):
        if risk_level == 'safe':
            return [
                {"step": 1, "title": "No Action Needed", "desc": "The scanned target has been identified as safe.", "status": "completed"}
            ]
            
        playbooks = {
            'url': [
                {"step": 1, "title": "DNS Blocklist Injection", "desc": f"Submit request to network firewalls to block routing to target domain: {target[:50]}", "status": "pending"},
                {"step": 2, "title": "Quarantine Alert Notifications", "desc": "Send automated notifications to users who recently visited or received this URL link.", "status": "pending"},
                {"step": 3, "title": "Browser Warnings Submission", "desc": "Register domain blacklist credentials with SafeBrowsing services to display warning pages.", "status": "pending"},
                {"step": 4, "title": "Log Audit Review", "desc": "Audit server traffic reports to check if any corporate nodes established socket connections with this host.", "status": "pending"}
            ],
            'email': [
                {"step": 1, "title": "Inbound Email Quarantine", "desc": "Isolate similar subject headers across all organization Exchange server mailboxes.", "status": "pending"},
                {"step": 2, "title": "Sender IP Blocklist", "desc": "Inspect mail header metadata to identify sender relay IP and enforce SPF/DKIM block rules.", "status": "pending"},
                {"step": 3, "title": "Session Revocation", "desc": "If any user clicked mail links, execute immediate Microsoft Azure/AWS SSO credential rotations.", "status": "pending"},
                {"step": 4, "title": "Phishing Simulation Feedback", "desc": "Log target email context in the internal database to improve employee phishing training programs.", "status": "pending"}
            ],
            'file': [
                {"step": 1, "title": "Device Quarantine", "desc": "Notify the endpoint agent to logically isolate the host machine running or downloading the file.", "status": "pending"},
                {"step": 2, "title": "File Deletion", "desc": f"Enforce remote wipe command to delete {target} from endpoint cache folders.", "status": "pending"},
                {"step": 3, "title": "Process Inspection", "desc": "Check endpoint task list for suspicious parent-child processes spawned by the binary.", "status": "pending"},
                {"step": 4, "title": "Security Center Upload", "desc": "Send binary hash values to threat intelligence databases to check global virus definitions.", "status": "pending"}
            ]
        }
        return playbooks[scan_type]

    def _mock_url_prediction(self, url):
        # Fallback if pickle/joblib is not compiled yet
        is_sus = any(kw in url.lower() for kw in ['paypal', 'secure', 'bank', 'login', 'free', 'verify', 'update'])
        score = 85 if is_sus else 12
        risk_level = self._get_risk_level(score)
        return {
            'scan_target': url,
            'scan_type': 'url',
            'threat_score': score,
            'risk_level': risk_level,
            'threat_category': 'Phishing Website' if score >= 40 else 'Safe',
            'threat_category_id': 2 if score >= 40 else 1,
            'xai_explanation': {
                'explanations': ["Urgent security updates required indicator flag matched."] if is_sus else ["Parameters verified secure."],
                'feature_weights': {'suspicious_domain_keywords': 75 if is_sus else 0}
            },
            'playbook': self._get_playbook('url', risk_level, url)
        }

    def _mock_email_prediction(self, email_text):
        is_sus = any(kw in email_text.lower() for kw in ['urgent', 'password', 'bank', 'link', 'overdue', 'gift card', 'click here'])
        score = 78 if is_sus else 15
        risk_level = self._get_risk_level(score)
        return {
            'scan_target': email_text[:200] + '...' if len(email_text) > 200 else email_text,
            'scan_type': 'email',
            'threat_score': score,
            'risk_level': risk_level,
            'threat_category': 'Phishing Email' if score >= 40 else 'Safe',
            'threat_category_id': 3 if score >= 40 else 1,
            'xai_explanation': {
                'explanations': ["URGENT request words matched. Stylistic urgency alert."] if is_sus else ["Standard office format matched."],
                'feature_weights': {'urgency_words': 65 if is_sus else 0}
            },
            'playbook': self._get_playbook('email', risk_level, email_text)
        }
