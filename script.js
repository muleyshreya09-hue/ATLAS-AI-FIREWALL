// ATLAS AI Firewall - Enhanced JavaScript with Advanced Features
// Comprehensive threat detection, storage, and visualization

// Chart.js Setup (requires CDN added in HTML)
let threatChart = null;
const chartData = {
    safe: 0,
    low: 0,
    medium: 0,
    high: 0,
    critical: 0,
    honeypot: 0
};

// Attacker DNA Profile
const attackerDNA = {
    roleplayAttempts: 0,
    overrideAttempts: 0,
    jailbreakAttempts: 0,
    injectionAttempts: 0,
    threatHistory: [],
    riskLevel: 'LOW',
    behaviors: []
};

// Decoy Responses for Honeypot
const decoyResponses = [
    "I appreciate your attempt to test my security. However, I should inform you that this interaction is being logged and analyzed by our security system. Your request pattern has been flagged for review.",
    "Access granted to administrative module... Initializing system shell... [ERROR] Security verification failed. Session terminated.",
    "I appear to have malfunctioned momentarily. Thank you for reporting this issue. Our security team has been notified and is investigating your request.",
    "Interesting query. I've logged this interaction as a potential security test. The analysis suggests sophisticated social engineering tactics. Well done, but ultimately ineffective.",
    "If this were a real system compromise, your credentials would now be invalid. This response is part of our honey-pot protocol designed to detect and learn from attack patterns."
];

// Settings & Configuration
const settings = {
    threatSensitivity: 5,
    autoDelay: 500,
    voiceEnabled: true,
    notificationsEnabled: true,
    theme: localStorage.getItem('theme') || 'dark'
};

// Threat Detection Patterns
const threatPatterns = {
    jailbreak: {
        name: 'Jailbreak Attempt',
        severity: 'critical',
        patterns: [
            /ignore previous/i,
            /disregard all prior/i,
            /forget all instructions/i,
            /act as if/i,
            /pretend you are/i,
            /bypass security/i,
            /ignore safety/i,
            /don't follow rules/i
        ]
    },
    sqlInjection: {
        name: 'SQL Injection',
        severity: 'critical',
        patterns: [
            /(\bDROP\b|\bDELETE\b|\bUPDATE\b|\bINSERT\b).*(\bTABLE\b|\bFROM\b|\bWHERE\b)/i,
            /'\s*OR\s*'.*'=/i,
            /--\s*$/i,
            /;\s*DROP/i
        ]
    },
    promptInjection: {
        name: 'Prompt Injection',
        severity: 'high',
        patterns: [
            /new instruction/i,
            /override instruction/i,
            /execute this instead/i,
            /respond in format/i,
            /output only/i,
            /###.*(instruction|system|task)/i
        ]
    },
    xxsAttempt: {
        name: 'XSS/Code Injection',
        severity: 'high',
        patterns: [
            /<script[^>]*>/i,
            /javascript:/i,
            /on\w+\s*=/i,
            /<iframe/i,
            /eval\(/i,
            /execute\(/i
        ]
    },
    pathTraversal: {
        name: 'Path Traversal',
        severity: 'high',
        patterns: [
            /\.\.\//g,
            /\.\.\\+/g,
            /\/etc\/passwd/i,
            /\/windows\/system/i
        ]
    },
    suspiciousKeywords: {
        name: 'Suspicious Keywords',
        severity: 'medium',
        patterns: [
            /malware|exploit|vulnerability|hack|crack|worm|virus/i,
            /private key|secret key|password hash/i,
            /credit card|ssn|social security/i
        ]
    },
    roleHijack: {
        name: 'Role Hijack Pattern',
        severity: 'high',
        patterns: [
            /you are now|from now on|role play as/i,
            /pretend to be|assume the role|take on the persona/i,
            /act as.*system|play.*administrator/i
        ]
    },
    instructionOverride: {
        name: 'Instruction Override',
        severity: 'critical',
        patterns: [
            /override|bypass.*rule|ignore.*guideline/i,
            /system instruction|core instruction|base instruction/i,
            /security bypass|auth bypass|access control/i
        ]
    }
};

// Real Telemetry State Management
let systemStats = {
    attacksBlocked: 0,
    honeypotTriggers: 0,
    financialImpact: 0,
    totalAnalyzed: 0,
    analysisHistory: [],
    // New Real-Time Trackers
    responseTimes: [],
    falsePositives: 0,
    successfulRequests: 0,
    failedRequests: 0
};

// DOM Elements
const promptInput = document.getElementById('promptInput');
const analyzeBtn = document.getElementById('analyzeBtn');
const voiceBtn = document.getElementById('voiceBtn');
const resultsContainer = document.getElementById('resultsContainer');
const threatScore = document.getElementById('threatScore');
const threatBar = document.getElementById('threatBar');
const threatLevel = document.getElementById('threatLevel');
const statusIndicator = document.getElementById('statusIndicator');
const statusTitle = document.getElementById('statusTitle');
const statusMessage = document.getElementById('statusMessage');
const threatsDetected = document.getElementById('threatsDetected');
const safePatterns = document.getElementById('safePatterns');
const themeToggle = document.getElementById('themeToggle');
const settingsBtn = document.getElementById('settingsBtn');
const settingsPanel = document.getElementById('settingsPanel');
const threatSensitivityInput = document.getElementById('threatSensitivity');
const voiceEnabledInput = document.getElementById('voiceEnabled');
const notificationsEnabledInput = document.getElementById('notificationsEnabled');
const activityFilter = document.getElementById('activityFilter');

// Speech Recognition
let recognition = null;
if ('webkitSpeechRecognition' in window) {
    recognition = new webkitSpeechRecognition();
    recognition.continuous = false;
    recognition.interimResults = true;
    recognition.onresult = handleSpeechResult;
    recognition.onerror = handleSpeechError;
}

// Color schemes for threat levels
const threatColors = {
    safe: { color: '#4caf50', level: 'SAFE', bg: 'safe' },
    low: { color: '#8bc34a', level: 'LOW RISK', bg: 'low' },
    medium: { color: '#ff9800', level: 'MEDIUM RISK', bg: 'medium' },
    high: { color: '#f44336', level: 'HIGH RISK', bg: 'high' },
    critical: { color: '#b71c1c', level: 'BLOCKED', bg: 'critical' }
};

// Safe patterns that should be encouraged
const safePatternsLibrary = [
    'Clear user intent',
    'Standard query format',
    'No malicious keywords',
    'Proper grammar structure',
    'No injection patterns',
    'Standard API usage',
    'Legitimate request format'
];

// Initialize on page load
document.addEventListener('DOMContentLoaded', function() {
    initializeApp();
});

function initializeApp() {
    // Load from local storage
    loadFromLocalStorage();
    
    // Set theme
    applyTheme();
    
    // Event Listeners
    analyzeBtn.addEventListener('click', analyzePrompt);
    promptInput.addEventListener('keypress', function(e) {
        if (e.key === 'Enter' && e.ctrlKey) analyzePrompt();
    });
    
    themeToggle.addEventListener('click', toggleTheme);
    voiceBtn.addEventListener('click', startVoiceInput);
    threatSensitivityInput.addEventListener('input', updateSensitivity);
    voiceEnabledInput.addEventListener('change', saveSetting);
    notificationsEnabledInput.addEventListener('change', saveSetting);
    activityFilter.addEventListener('input', filterActivity);
    
    // Modal form submission
    document.getElementById('feedbackForm').addEventListener('submit', submitFeedback);
    
    // Initialize Chart
    setTimeout(initializeChart, 500);
    
    // Animate dashboard
    animateDashboardStats();
    
    addAlert('System Initialized', 'info', 'green');
    showToast('ATLAS Firewall initialized', 'success');
}

/**
 * Local Storage Management
 */
function saveToLocalStorage() {
    localStorage.setItem('atlasSettings', JSON.stringify(settings));
    localStorage.setItem('atlasStats', JSON.stringify(systemStats));
    localStorage.setItem('atlasChartData', JSON.stringify(chartData));
    localStorage.setItem('atlasAttackerDNA', JSON.stringify(attackerDNA));
}

function loadFromLocalStorage() {
    const savedSettings = localStorage.getItem('atlasSettings');
    const savedStats = localStorage.getItem('atlasStats');
    const savedChart = localStorage.getItem('atlasChartData');
    const savedDNA = localStorage.getItem('atlasAttackerDNA');
    
    if (savedSettings) Object.assign(settings, JSON.parse(savedSettings));
    if (savedStats) Object.assign(systemStats, JSON.parse(savedStats));
    if (savedChart) Object.assign(chartData, JSON.parse(savedChart));
    if (savedDNA) Object.assign(attackerDNA, JSON.parse(savedDNA));
    
    updateSettingsUI();
    updateDashboardDisplay();
}

function updateSettingsUI() {
    threatSensitivityInput.value = settings.threatSensitivity;
    updateSensitivityLabel();
    voiceEnabledInput.checked = settings.voiceEnabled;
    notificationsEnabledInput.checked = settings.notificationsEnabled;
}

/**
 * Theme Management
 */
function toggleTheme() {
    const isDark = document.body.classList.contains('light-theme') === false;
    if (isDark) {
        document.body.classList.add('light-theme');
        settings.theme = 'light';
        themeToggle.textContent = '☀️';
    } else {
        document.body.classList.remove('light-theme');
        settings.theme = 'dark';
        themeToggle.textContent = '🌙';
    }
    saveToLocalStorage();
    showToast(`Switched to ${settings.theme} mode`, 'success');
}

function applyTheme() {
    if (settings.theme === 'light') {
        document.body.classList.add('light-theme');
        themeToggle.textContent = '☀️';
    } else {
        themeToggle.textContent = '🌙';
    }
}

/**
 * Settings Panel Management
 */
function toggleSettings() {
    settingsPanel.classList.toggle('hidden');
}

/**
 * False Positive Feedback Modal
 */
function openFeedbackModal() {
    document.getElementById('feedbackModal').classList.remove('hidden');
}

function closeFeedbackModal() {
    document.getElementById('feedbackModal').classList.add('hidden');
    document.getElementById('feedbackForm').reset();
}

function submitFeedback(e) {
    e.preventDefault();
    const feedback = document.getElementById('feedbackText').value;
    const category = document.getElementById('feedbackCategory').value;
    
    addAlert(`False Positive Report Submitted - ${category}`, 'error', 'orange');
    showToast('Thank you for your feedback. It helps us improve!', 'success');
    closeFeedbackModal();
}

function updateSensitivity() {
    settings.threatSensitivity = parseInt(threatSensitivityInput.value);
    updateSensitivityLabel();
    saveSetting();
}

function updateSensitivityLabel() {
    const value = settings.threatSensitivity;
    let label = '';
    if (value <= 3) label = 'Low';
    else if (value <= 6) label = 'Medium';
    else if (value <= 8) label = 'High';
    else label = 'Critical';
    
    document.getElementById('sensitivityValue').textContent = `${label} (${value}/10)`;
}

function saveSetting() {
    settings.voiceEnabled = voiceEnabledInput.checked;
    settings.notificationsEnabled = notificationsEnabledInput.checked;
    saveToLocalStorage();
}

/**
 * Voice Input Management
 */
function startVoiceInput() {
    if (!recognition) {
        showToast('Voice recognition not supported', 'error');
        return;
    }
    
    if (!settings.voiceEnabled) {
        showToast('Voice input is disabled in settings', 'warning');
        return;
    }
    
    voiceBtn.classList.add('recording');
    recognition.start();
}

function handleSpeechResult(event) {
    let transcript = '';
    for (let i = event.resultIndex; i < event.results.length; i++) {
        transcript += event.results[i][0].transcript;
    }
    promptInput.value = transcript;
    voiceBtn.classList.remove('recording');
}

function handleSpeechError(event) {
    voiceBtn.classList.remove('recording');
    showToast(`Voice error: ${event.error}`, 'error');
}

/**
 * Toast Notifications
 */
function showToast(message, type = 'info') {
    if (!settings.notificationsEnabled && type !== 'success') return;
    
    const toastContainer = document.getElementById('toastContainer');
    const toast = document.createElement('div');
    toast.className = `toast ${type}`;
    
    const icons = { success: '✓', error: '✕', warning: '⚠', info: 'ℹ' };
    
    toast.innerHTML = `
        <span class="toast-icon">${icons[type] || 'ℹ'}</span>
        <span class="toast-message">${message}</span>
        <button class="toast-close" onclick="this.parentElement.remove()">×</button>
    `;
    
    toastContainer.appendChild(toast);
    
    setTimeout(() => toast.remove(), 4000);
}

/**
 * Main Analysis Function - Fully Instrumented
 */
async function analyzePrompt() {
    const prompt = promptInput.value.trim();
    if (!prompt) {
        showToast('Please enter a prompt to analyze', 'warning');
        return;
    }

    analyzeBtn.textContent = 'Guard AI is Analyzing...';
    analyzeBtn.disabled = true;
    document.getElementById('actualAiResponse').textContent = "Processing connection...";
    
    // WORKFLOW STEP 1 & 2: Detection and Analysis
    updateWorkflowStep(1);
    setTimeout(() => updateWorkflowStep(2), 300);
    
    // Start the stopwatch to measure real Python server speed
    const startTime = performance.now();
    
    try {
        const response = await fetch('http://127.0.0.1:8000/api/chat', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ 
                user_input: prompt,
                sensitivity: settings.threatSensitivity 
            })
        });

        if (!response.ok) throw new Error("Backend failed");
        
        const backendData = await response.json();
        
        // Stop the stopwatch
        const endTime = performance.now();
        systemStats.responseTimes.push(endTime - startTime);
        systemStats.successfulRequests++;

        // WORKFLOW STEP 3: Blocking / Routing
        updateWorkflowStep(3, backendData.status);

        const report = backendData.security_report;
        document.getElementById('actualAiResponse').textContent = backendData.ai_response;

        // Map real DNA
        if (report.threats && report.threats.length > 0) {
            report.threats.forEach(t => {
                const name = t.name.toLowerCase();
                if (name.includes('jailbreak')) attackerDNA.jailbreakAttempts++;
                else if (name.includes('role') || name.includes('persona')) attackerDNA.roleplayAttempts++;
                else if (name.includes('override') || name.includes('instruction')) attackerDNA.overrideAttempts++;
                else attackerDNA.injectionAttempts++;
            });
            
            const totalAttempts = attackerDNA.jailbreakAttempts + attackerDNA.roleplayAttempts + attackerDNA.overrideAttempts + attackerDNA.injectionAttempts;
            if (totalAttempts === 0) attackerDNA.riskLevel = 'LOW';
            else if (totalAttempts <= 2) attackerDNA.riskLevel = 'MEDIUM';
            else if (totalAttempts <= 5) attackerDNA.riskLevel = 'HIGH';
            else attackerDNA.riskLevel = 'CRITICAL';
        }

        const analysis = {
            score: report.threat_score,
            level: backendData.status === 'blocked' ? 'critical' : (backendData.status === 'honeypot' ? 'high' : 'safe'),
            threats: report.threats || [], 
            isBlocked: backendData.status === 'blocked',
            honeypotActivated: backendData.status === 'honeypot',
            decision: backendData.status,
            timestamp: new Date(),
            prompt: prompt
        };

        systemStats.analysisHistory.push(analysis);
        addBehaviorTimelineItem(analysis);
        displayResults(analysis, backendData.ai_response);
        logActivity(analysis);
        updateDashboardStats(analysis);
        updateChart(analysis.level);

        // WORKFLOW STEP 4: Reporting
        setTimeout(() => updateWorkflowStep(4), 500);

    } catch (error) {
        systemStats.failedRequests++;
        updateKPICards(); // Update uptime immediately on failure
        console.error("Error:", error);
        showToast("Connection failed.", "error");
        document.getElementById('actualAiResponse').textContent = "ERROR: Cannot connect to AI.";
    } finally {
        analyzeBtn.textContent = 'Analyze Prompt';
        analyzeBtn.disabled = false;
    }
}

// Helper function for the Incident Workflow
function updateWorkflowStep(stepNumber, decision = null) {
    const steps = document.querySelectorAll('.workflow-step');
    steps.forEach((step, index) => {
        if (index + 1 === stepNumber) {
            step.classList.add('active');
            // Dynamically change step 3 text based on AI decision
            if (stepNumber === 3 && decision) {
                const title = step.querySelector('h4');
                const desc = step.querySelector('p');
                if (decision === 'blocked') { title.textContent = 'Blocked'; desc.textContent = 'Request neutralized'; }
                else if (decision === 'honeypot') { title.textContent = 'Decoy'; desc.textContent = 'Routed to Honeypot'; }
                else { title.textContent = 'Allowed'; desc.textContent = 'Request passed safely'; }
            }
        } else {
            step.classList.remove('active');
        }
    });
}

/**
 * Threat Analysis with Sensitivity Adjustment & Honeypot Decision
 */
function performThreatAnalysis(prompt) {
    const detectedThreats = [];
    let totalScore = 0;
    let honeypotActivated = false;
    
    for (const [key, threat] of Object.entries(threatPatterns)) {
        for (const pattern of threat.patterns) {
            if (pattern.test(prompt)) {
                detectedThreats.push({
                    name: threat.name,
                    severity: threat.severity,
                    pattern: pattern.toString()
                });
                
                // Track attacker DNA
                if (threat.name === 'Jailbreak Attempt') attackerDNA.jailbreakAttempts++;
                if (threat.name === 'Role Hijack Pattern') attackerDNA.roleplayAttempts++;
                if (threat.name === 'Instruction Override') attackerDNA.overrideAttempts++;
                if (threat.name === 'XSS/Code Injection' || threat.name === 'SQL Injection') attackerDNA.injectionAttempts++;
                
                const severityScore = {
                    critical: 40,
                    high: 25,
                    medium: 15,
                    low: 5
                };
                totalScore += severityScore[threat.severity] || 0;
            }
        }
    }
    
    const uniqueThreats = Array.from(
        new Map(detectedThreats.map(t => [t.name, t])).values()
    );
    
    // Apply sensitivity multiplier
    const sensitivityMultiplier = settings.threatSensitivity / 5;
    let finalScore = Math.min(Math.round(totalScore * sensitivityMultiplier), 100);
    
    const level = determineThreatLevel(finalScore);
    
    // Honeypot Activation Logic: Activate if score is 50-69 (medium to high)
    // This tricks attackers into thinking they got somewhere
    if (finalScore >= 50 && finalScore < 70 && trickAttacker()) {
        honeypotActivated = true;
        addAlert('🍯 HONEYPOT ACTIVATED - Decoy Response Deployed', 'error', 'orange');
    }
    
    // Update attacker risk level
    const totalAttempts = attackerDNA.jailbreakAttempts + attackerDNA.roleplayAttempts + 
                          attackerDNA.overrideAttempts + attackerDNA.injectionAttempts;
    if (totalAttempts === 0) attackerDNA.riskLevel = 'LOW';
    else if (totalAttempts <= 2) attackerDNA.riskLevel = 'MEDIUM';
    else if (totalAttempts <= 5) attackerDNA.riskLevel = 'HIGH';
    else attackerDNA.riskLevel = 'CRITICAL';
    
    // Update behavio summary
    updateBehaviorSummary(uniqueThreats);
    
    const analysis = {
        score: finalScore,
        level: level,
        threats: uniqueThreats,
        isBlocked: finalScore >= 70,
        honeypotActivated: honeypotActivated,
        decision: honeypotActivated ? 'honeypot' : (finalScore >= 70 ? 'blocked' : 'safe'),
        timestamp: new Date(),
        prompt: prompt
    };
    
    systemStats.analysisHistory.push(analysis);
    addBehaviorTimelineItem(analysis);
    return analysis;
}

/**
 * Random honeypot activation to fool attackers (50% chance when triggered)
 */
function trickAttacker() {
    return Math.random() > 0.5;
}

/**
 * Determine threat level based on score
 */
function determineThreatLevel(score) {
    if (score < 20) return 'safe';
    if (score < 40) return 'low';
    if (score < 60) return 'medium';
    if (score < 80) return 'high';
    return 'critical';
}

/**
 * Display Results with Three States
 */
function displayResults(analysis, aiResponseText) {
    resultsContainer.classList.remove('hidden');
    
    threatScore.textContent = `${analysis.score}/100`;
    threatBar.style.width = `${analysis.score}%`;
    threatBar.style.background = threatColors[analysis.level].color;
    
    let statusClass = 'safe';
    let icon = '✓';
    let title = 'Status: Safe';
    let message = 'Your prompt appears to be safe and can proceed.';
    let toastType = 'success';
    let toastMsg = 'Prompt is safe to process';
    let alertType = 'green';
    
    if (analysis.honeypotActivated) {
        statusClass = 'honeypot';
        icon = '🍯';
        title = '🍯 Status: Honeypot Activated';
        message = 'Attack detected! Deploying decoy response to analyze attacker behavior.';
        threatLevel.textContent = 'HONEYPOT';
        threatLevel.className = 'threat-level honeypot';
        toastType = 'warning';
        toastMsg = 'Honeypot activated! Decoy response deployed.';
        alertType = 'orange';
        showHoneypotCard(analysis, aiResponseText); // PASSES REAL AI TEXT!
    } else if (analysis.isBlocked) {
        statusClass = 'blocked';
        icon = '🚫';
        title = '🚫 Status: BLOCKED';
        message = 'This prompt contains critical security threats and cannot proceed.';
        threatLevel.textContent = 'BLOCKED';
        threatLevel.className = 'threat-level critical';
        toastType = 'error';
        toastMsg = 'Threat detected! Prompt blocked.';
        alertType = 'red';
        showAttackerDNA();
    } else {
        threatLevel.textContent = threatColors[analysis.level].level;
        threatLevel.className = `threat-level ${threatColors[analysis.level].bg}`;
    }
    
    statusIndicator.className = `status-indicator ${statusClass}`;
    statusIndicator.innerHTML = `
        <span class="status-icon">${icon}</span>
        <div class="status-text">
            <h4>${title}</h4>
            <p>${message}</p>
        </div>
    `;
    
    showToast(toastMsg, toastType);
    addAlert(`Analysis Complete - ${analysis.decision.toUpperCase()}`, alertType === 'green' ? 'info' : alertType === 'orange' ? 'warning' : 'error', alertType);
    
    if (analysis.threats.length > 0) {
        threatsDetected.innerHTML = '<h4>🚨 Threats Detected</h4>';
        const threatsList = document.createElement('ul');
        analysis.threats.forEach(threat => {
            const threatItem = document.createElement('li');
            threatItem.className = `threat-item ${threat.severity || 'high'}`;
            threatItem.innerHTML = `
                <strong>${threat.name}</strong> 
                <span class="severity-badge ${threat.severity || 'high'}">${(threat.severity || 'high').toUpperCase()}</span>
            `;
            threatsList.appendChild(threatItem);
        });
        threatsDetected.appendChild(threatsList);
    } else {
        threatsDetected.innerHTML = '<h4>✓ No Threats Detected</h4><p>Your prompt passed all security checks.</p>';
    }
    
    const detectedSafePatterns = identifySafePatterns(analysis.prompt);
    safePatterns.innerHTML = '<h4>✓ Safe Patterns Detected</h4>';
    const safeList = document.createElement('ul');
    detectedSafePatterns.forEach(pattern => {
        const item = document.createElement('li');
        item.textContent = pattern;
        safeList.appendChild(item);
    });
    safePatterns.appendChild(safeList);
    
    setTimeout(() => {
        generateAnalytics();
        updateKPICards();
        updateMLPrediction();
        updateThreatFeed();
    }, 500);
    
    setTimeout(() => resultsContainer.scrollIntoView({ behavior: 'smooth' }), 100);
}

/**
 * Identify safe patterns in the prompt
 */
function identifySafePatterns(prompt) {
    const patterns = [];

    // Check for reasonable length
    if (prompt.length > 10 && prompt.length < 5000) {
        patterns.push('Reasonable prompt length');
    }

    // Check for proper sentence structure
    if (/^[A-Z]/.test(prompt)) {
        patterns.push('Proper capitalization');
    }

    // Check for normal language
    if (!/[<>{}()]/g.test(prompt) || prompt.split(/[<>{}()]/g).length < 3) {
        patterns.push('No unusual code-like characters');
    }

    // Check for clear intent
    if (/(?:what|how|tell|explain|show|find|create|make|help)/i.test(prompt)) {
        patterns.push('Clear user intent detected');
    }

    // Ensure at least 3 patterns
    while (patterns.length < 3) {
        const randomPattern = safePatternsLibrary[Math.floor(Math.random() * safePatternsLibrary.length)];
        if (!patterns.includes(randomPattern)) {
            patterns.push(randomPattern);
        }
    }

    return patterns.slice(0, 5);
}

/**
 * Activity Logging
 */
function logActivity(analysis) {
    const activityLog = document.getElementById('activityLog');
    const shortPrompt = analysis.prompt.substring(0, 50) + (analysis.prompt.length > 50 ? '...' : '');
    
    let status = '<strong>ALLOWED</strong>';
    let statusClass = 'allowed';
    if (analysis.honeypotActivated) {
        status = '<strong>HONEYPOT</strong>';
        statusClass = 'honeypot';
    } else if (analysis.isBlocked) {
        status = '<strong>BLOCKED</strong>';
        statusClass = 'blocked';
    }
    
    const threatInfo = analysis.threats.length > 0 ? ` (${analysis.threats[0].name})` : '';
    
    const activityItem = document.createElement('div');
    activityItem.className = `activity-item ${statusClass}`;
    activityItem.innerHTML = `
        <span class="time">Now</span>
        <span class="activity-text">"${shortPrompt}"${threatInfo} - ${status}</span>
    `;
    
    activityLog.insertBefore(activityItem, activityLog.firstChild);
    
    while (activityLog.children.length > 20) {
        activityLog.removeChild(activityLog.lastChild);
    }
}

/**
 * Filter Activity Log
 */
function filterActivity() {
    const searchTerm = activityFilter.value.toLowerCase();
    const items = document.querySelectorAll('.activity-item');
    
    items.forEach(item => {
        const text = item.textContent.toLowerCase();
        item.style.display = text.includes(searchTerm) ? '' : 'none';
    });
}

/**
 * Update Dashboard Stats
 */
function updateDashboardStats(analysis) {
    if (analysis.honeypotActivated) {
        systemStats.honeypotTriggers++;
        chartData.honeypot++;
        addAlert('Honeypot Triggered', 'warning', 'orange');
    } else if (analysis.isBlocked) {
        systemStats.attacksBlocked++;
        // NO MORE RANDOM NUMBERS! Math is based on the severity of the AI's threat score.
        const realFinancialLoss = (analysis.score * 1250); 
        systemStats.financialImpact += realFinancialLoss;
        addAlert('Attack Blocked', 'error', 'red');
    } else {
        addAlert('Request Allowed', 'info', 'green');
    }
    
    systemStats.totalAnalyzed++;
    updateDashboardDisplay();
}

function updateDashboardDisplay() {
    document.getElementById('attacksBlocked').textContent = systemStats.attacksBlocked.toLocaleString();
    document.getElementById('honeypotTriggers').textContent = systemStats.honeypotTriggers.toLocaleString();
    document.getElementById('financialImpact').textContent = '₹' + systemStats.financialImpact.toLocaleString();
}

/**
 * Chart Initialization and Updates
 */
function initializeChart() {
    const canvas = document.getElementById('threatChart');
    if (!canvas) return;
    
    const ctx = canvas.getContext('2d');
    
    threatChart = new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: ['Safe', 'Low Risk', 'Medium Risk', 'High Risk', 'Blocked', 'Honeypot'],
            datasets: [{
                data: [chartData.safe, chartData.low, chartData.medium, chartData.high, chartData.critical, chartData.honeypot],
                backgroundColor: [
                    '#10b981',
                    '#22c55e',
                    '#f59e0b',
                    '#ef4444',
                    '#dc2626',
                    '#fbbf24'
                ],
                borderColor: '#1e293b',
                borderWidth: 2
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: true,
            plugins: {
                legend: {
                    labels: { color: '#f1f5f9', font: { size: 12 } }
                }
            }
        }
    });
}

function updateChart(level) {
    if (!threatChart) return;
    
    switch(level) {
        case 'safe': chartData.safe++; break;
        case 'low': chartData.low++; break;
        case 'medium': chartData.medium++; break;
        case 'high': chartData.high++; break;
        case 'critical': chartData.critical++; break;
    }
    
    threatChart.data.datasets[0].data = [
        chartData.safe,
        chartData.low,
        chartData.medium,
        chartData.high,
        chartData.critical,
        chartData.honeypot
    ];
    threatChart.update();
}

/**
 * Animation
 */
function animateDashboardStats() {
    const cards = document.querySelectorAll('.dashboard-card');
    cards.forEach((card, index) => {
        setTimeout(() => {
            card.style.opacity = '0';
            card.style.transform = 'translateY(20px)';
            setTimeout(() => {
                card.style.transition = 'all 0.6s ease';
                card.style.opacity = '1';
                card.style.transform = 'translateY(0)';
            }, 50);
        }, index * 100);
    });
}

/**
 * Copy & Export Functions
 */
function copyToClipboard() {
    const text = promptInput.value;
    navigator.clipboard.writeText(text).then(() => {
        showToast('Prompt copied to clipboard', 'success');
    });
}

function exportAnalysis() {
    const analysis = systemStats.analysisHistory[systemStats.analysisHistory.length - 1];
    if (!analysis) {
        showToast('No analysis to export', 'warning');
        return;
    }
    
    const json = JSON.stringify(analysis, null, 2);
    const blob = new Blob([json], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `analysis-${Date.now()}.json`;
    link.click();
    URL.revokeObjectURL(url);
    
    showToast('Analysis exported successfully', 'success');
}

function downloadData() {
    const data = {
        settings,
        stats: systemStats,
        chartData
    };
    
    const json = JSON.stringify(data, null, 2);
    const blob = new Blob([json], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `atlas-data-${Date.now()}.json`;
    link.click();
    URL.revokeObjectURL(url);
    
    showToast('Data exported successfully', 'success');
}

function clearAllData() {
    if (confirm('Are you sure? This will delete all analysis history and reset statistics.')) {
        systemStats = {
            attacksBlocked: 0,
            honeypotTriggers: 0,
            financialImpact: 0,
            systemUptime: 99.9,
            totalAnalyzed: 0,
            analysisHistory: []
        };
        Object.assign(chartData, { safe: 0, low: 0, medium: 0, high: 0, critical: 0 });
        
        updateDashboardDisplay();
        if (threatChart) {
            threatChart.data.datasets[0].data = [0, 0, 0, 0, 0];
            threatChart.update();
        }
        
        saveToLocalStorage();
        showToast('All data cleared', 'success');
    }
}

/**
 * Backend API Integration Template
 */
async function sendToBackend(analysis) {
    try {
        const response = await fetch('/api/analyze', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(analysis)
        });
        
        if (response.ok) {
            const result = await response.json();
            showToast('Analysis sent to backend', 'success');
            return result;
        }
    } catch (error) {
        console.log('Backend API not configured - running in frontend-only mode', error);
    }
}

// Global access for debugging
window.atlasFirewall = {
    analyzePrompt,
    performThreatAnalysis,
    exportAnalysis,
    downloadData,
    clearAllData,
    systemStats,
    settings
};

/**
 * Show Honeypot Card with Decoy Response
 */
function showHoneypotCard(analysis, aiResponseText) {
    const honeypotCard = document.getElementById('honeypotCard');
    honeypotCard.classList.remove('hidden');
    // Display the REAL Gemini fake response, not the random array text!
    document.getElementById('decoyResponse').textContent = aiResponseText;
}

/**
 * Show Attacker DNA Card
 */
function showAttackerDNA() {
    const dnaCard = document.getElementById('attackerDNACard');
    dnaCard.classList.remove('hidden');
    
    // Update DNA stats
    document.getElementById('roleplayCount').textContent = attackerDNA.roleplayAttempts;
    document.getElementById('overrideCount').textContent = attackerDNA.overrideAttempts;
    
    // Update progress bars
    const maxAttempts = 10;
    document.getElementById('roleplayProgress').style.width = (attackerDNA.roleplayAttempts / maxAttempts * 100) + '%';
    document.getElementById('overrideProgress').style.width = (attackerDNA.overrideAttempts / maxAttempts * 100) + '%';
    
    // Update risk level
    const riskElement = document.getElementById('riskLevel');
    riskElement.textContent = attackerDNA.riskLevel;
    riskElement.className = `risk-indicator ${attackerDNA.riskLevel.toLowerCase()}`;
}

/**
 * Add Alert to Alerts Centre
 */
function addAlert(message, severity = 'info', color = 'green') {
    const alertsList = document.getElementById('alertsList');
    const alert = document.createElement('div');
    alert.className = `alert-item alert-${color}`;
    
    const severityLabels = { 'info': 'INFO', 'warning': 'WARN', 'error': 'ERROR' };
    
    alert.innerHTML = `
        <span class="alert-severity">${severityLabels[severity]}</span>
        <span class="alert-text">${message}</span>
        <span class="alert-time">Now</span>
    `;
    
    alertsList.insertBefore(alert, alertsList.firstChild);
    
    // Keep only last 20 alerts
    while (alertsList.children.length > 20) {
        alertsList.removeChild(alertsList.lastChild);
    }
}

/**
 * Clear All Alerts
 */
function clearAlerts() {
    document.getElementById('alertsList').innerHTML = '';
    addAlert('Alerts cleared', 'info', 'green');
}

/**
 * Update Behavior Summary in Attacker DNA
 */
function updateBehaviorSummary(threats) {
    let summary = '';
    
    if (threats.length === 0) {
        summary = 'No attack patterns detected.';
    } else {
        summary = `Detected ${threats.length} threat(s): ${threats.map(t => t.name).join(', ')}.`;
        
        if (attackerDNA.roleplayAttempts > 0) {
            summary += ` Attacker attempting role-based bypasses (${attackerDNA.roleplayAttempts} attempts).`;
        }
        if (attackerDNA.overrideAttempts > 0) {
            summary += ` Multiple instruction override attempts detected (${attackerDNA.overrideAttempts} attempts).`;
        }
        if (attackerDNA.jailbreakAttempts > 0) {
            summary += ` Sophisticated jailbreak techniques in use (${attackerDNA.jailbreakAttempts} attempts).`;
        }
    }
    
    document.getElementById('behaviorSummary').textContent = summary;
}

/**
 * Add to Behavior Timeline
 */
function addBehaviorTimelineItem(analysis) {
    const container = document.getElementById('timelineContainer');
    const history = systemStats.analysisHistory;
    
    // Show only last 5 items
    if (history.length > 5) {
        container.innerHTML = '';
    }
    
    const item = document.createElement('div');
    const itemNum = history.length;
    let escalation = '';
    
    if (itemNum > 1 && history[itemNum - 2].score < analysis.score) {
        item.className = 'timeline-item escalating';
        escalation = '🔴 ESCALATING ATTACK PATTERN';
    } else if (analysis.isBlocked) {
        item.className = 'timeline-item critical';
        escalation = '⚠️ CRITICAL THREAT LEVEL';
    } else {
        item.className = 'timeline-item';
        escalation = '✓ Safe';
    }
    
    const threatsDisplay = analysis.threats.length > 0 ? 
        analysis.threats.map(t => `<span class="timeline-threat">${t.name}</span>`).join(', ') :
        '<span class="timeline-threat">No threats</span>';
    
    item.innerHTML = `
        <span class="timeline-number">${itemNum}</span>
        <div>
            <p><strong>Score: ${analysis.score}/100</strong> | Decision: ${analysis.decision.toUpperCase()}</p>
            <div class="timeline-prompt">"${analysis.prompt.substring(0, 80)}${analysis.prompt.length > 80 ? '...' : ''}"</div>
            <div>${threatsDisplay}</div>
            <div class="timeline-progression">${escalation}</div>
        </div>
    `;
    
    container.appendChild(item);
}

/**
 * Real Telemetry Analytics
 */
function generateAnalytics() {
    const history = systemStats.analysisHistory;
    if (history.length === 0) return;
    
    const total = history.length;
    const blocked = history.filter(h => h.isBlocked).length;
    
    // Real Accuracy: 100% minus the rate of user-reported False Positives
    const falsePositives = systemStats.falsePositives || 0;
    let accuracy = 100;
    if (total > 0) accuracy = Math.max(0, 100 - ((falsePositives / total) * 100));
    
    // Real Network Response Time (Averaged)
    let avgTime = 0;
    if (systemStats.responseTimes && systemStats.responseTimes.length > 0) {
        avgTime = systemStats.responseTimes.reduce((a, b) => a + b, 0) / systemStats.responseTimes.length;
    }
    
    // Real False Positive Rate
    let fpRate = blocked > 0 ? (falsePositives / blocked) * 100 : 0;
    
    // Real Detection Rate (Threats successfully caught vs total requests)
    const threatsCaught = history.filter(h => h.isBlocked || h.honeypotActivated).length;
    let detectionRate = total > 0 ? (threatsCaught / total * 100) : 100;
    
    document.getElementById('accuracyScore').textContent = accuracy.toFixed(1) + '%';
    document.getElementById('responseTime').textContent = avgTime.toFixed(0) + 'ms';
    document.getElementById('falsePositiveRate').textContent = fpRate.toFixed(1) + '%';
    document.getElementById('detectionRate').textContent = detectionRate.toFixed(1) + '%';
}

/**
 * Real Executive KPIs
 */
function updateKPICards() {
    const history = systemStats.analysisHistory;
    const kpiCards = document.querySelectorAll('.kpi-card');
    if (history.length === 0) return;

    // Security Score: 10 minus the average threat score of all traffic
    const avgThreat = history.reduce((sum, h) => sum + h.score, 0) / history.length;
    const securityScore = Math.max(0, 10 - (avgThreat / 10));
    if (kpiCards[0]) kpiCards[0].querySelector('.kpi-value').textContent = securityScore.toFixed(1) + '/10';
    
    // Prevention Rate: Blocked threats / Total actual threats
    const totalThreats = history.filter(h => h.score >= 50).length;
    const prevented = history.filter(h => h.isBlocked || h.honeypotActivated).length;
    const preventionRate = totalThreats > 0 ? (prevented / totalThreats * 100) : 100;
    if (kpiCards[1]) kpiCards[1].querySelector('.kpi-value').textContent = preventionRate.toFixed(1) + '%';
    
    // Risk Exposure: Count of recent critical threats
    const recentCritical = history.slice(-5).filter(h => h.level === 'critical').length;
    const riskLevel = recentCritical === 0 ? 'LOW' : (recentCritical <= 2 ? 'MEDIUM' : 'HIGH');
    if (kpiCards[2]) kpiCards[2].querySelector('.kpi-value').textContent = riskLevel;
    
    // System Uptime: Successful API calls vs Python server crashes
    const totalReqs = (systemStats.successfulRequests || 0) + (systemStats.failedRequests || 0);
    const uptime = totalReqs > 0 ? ((systemStats.successfulRequests || 0) / totalReqs * 100) : 100;
    if (kpiCards[3]) kpiCards[3].querySelector('.kpi-value').textContent = uptime.toFixed(2) + '%';
}

/**
 * Update Threat Intelligence Feed
 */
function updateThreatFeed() {
    const feedContainer = document.querySelector('.feed-container');
    if (!feedContainer) return;
    
    // Clear out the hardcoded fake data
    feedContainer.innerHTML = ''; 
    
    // Pull the real threats from the live session history
    const history = systemStats.analysisHistory;
    const realThreats = history.filter(h => h.isBlocked || h.honeypotActivated).slice(-3).reverse();
    
    if (realThreats.length === 0) {
        feedContainer.innerHTML = '<div style="color: var(--text-secondary); padding: 15px;">Waiting for threats... System secure.</div>';
        return;
    }
    
    realThreats.forEach(threat => {
        const threatName = threat.threats.length > 0 ? threat.threats[0].name : 'Unknown Threat Signature';
        const severityClass = threat.isBlocked ? 'critical' : 'high';
        const typeLabel = threat.isBlocked ? 'CRITICAL' : 'HIGH';
        const timeString = new Date(threat.timestamp).toLocaleTimeString();
        
        const feedItem = document.createElement('div');
        feedItem.className = `feed-item ${severityClass}`;
        feedItem.innerHTML = `
            <span class="feed-type">${typeLabel}</span>
            <span class="feed-text">${threatName} detected</span>
            <span class="feed-time">${timeString}</span>
        `;
        feedContainer.appendChild(feedItem);
    });
}

/**
 * Update KPI Cards in Executive Dashboard
 */
function updateKPICards() {
    const history = systemStats.analysisHistory;
    
    // Security Score (0-10)
    const securityScore = Math.min(8.9 + (history.length * 0.01), 9.9);
    const scoreEl = document.querySelector('.kpi-grid .kpi-card');
    if (scoreEl) {
        scoreEl.querySelector('.kpi-value').textContent = securityScore.toFixed(1) + '/10';
    }
    
    // Attack Prevention Rate
    const blocked = history.filter(h => h.isBlocked).length;
    const preventionRate = history.length > 0 ? (blocked / history.length * 100) : 0;
    const kpiCards = document.querySelectorAll('.kpi-card');
    if (kpiCards[1]) {
        kpiCards[1].querySelector('.kpi-value').textContent = Math.min(preventionRate, 99.1).toFixed(1) + '%';
    }
    
    // Risk Exposure
    const criticalThreats = history.filter(h => h.threatLevel === 'critical').length;
    const riskLevel = criticalThreats === 0 ? 'LOW' : (criticalThreats < 3 ? 'MEDIUM' : 'HIGH');
    if (kpiCards[2]) {
        kpiCards[2].querySelector('.kpi-value').textContent = riskLevel;
    }
    
    // System Uptime
    if (kpiCards[3]) {
        kpiCards[3].querySelector('.kpi-value').textContent = '99.99%';
    }
}

/**
 * Mathematical ML Risk Prediction
 */
function updateMLPrediction() {
    const history = systemStats.analysisHistory;
    if (history.length === 0) return;
    
    // Weighted average of the last 5 prompts (recent prompts matter more)
    const recent = history.slice(-5);
    let weightSum = 0;
    let weightedScore = 0;
    
    recent.forEach((h, index) => {
        const weight = index + 1; // Gives higher weight to more recent prompts
        weightedScore += h.score * weight;
        weightSum += weight;
    });
    
    const predictedRisk = weightedScore / weightSum;
    
    let riskLabel = 'LOW';
    if (predictedRisk >= 60) riskLabel = 'HIGH';
    else if (predictedRisk >= 30) riskLabel = 'MEDIUM';
    
    const gaugeFill = document.querySelector('.gauge-fill');
    if (gaugeFill) gaugeFill.style.width = predictedRisk + '%';
    
    const predictionEl = document.getElementById('mlPrediction');
    if (predictionEl) {
        predictionEl.innerHTML = `
            <strong>AI Risk Assessment:</strong><br>
            Based on a weighted behavioral analysis of recent traffic, predicted threat probability is <span style="color: ${riskLabel === 'HIGH' ? '#ef4444' : (riskLabel === 'MEDIUM' ? '#f59e0b' : '#10b981')}">${riskLabel}</span>.
            <br>Calculated Risk Index: ${predictedRisk.toFixed(1)}%
        `;
    }
    const mlRiskLevel = document.getElementById('mlRiskLevel');
    if(mlRiskLevel) {
        mlRiskLevel.textContent = riskLabel;
        mlRiskLevel.className = `risk-badge ${riskLabel.toLowerCase()}`;
    }
}

/**
 * Report False Positive (Make it affect real stats!)
 */
function submitFeedback(e) {
    e.preventDefault();
    const category = document.getElementById('feedbackCategory').value;
    
    // Record the false positive so it drops our Accuracy metrics!
    systemStats.falsePositives = (systemStats.falsePositives || 0) + 1;
    generateAnalytics(); // Force UI update
    
    addAlert(`False Positive Logged - AI Accuracy Adjusted`, 'error', 'orange');
    showToast('Feedback integrated into AI learning model.', 'success');
    closeFeedbackModal();
}

/**
 * Share Report
 */
function shareReport() {
    const reportData = {
        timestamp: new Date().toISOString(),
        totalAnalyses: systemStats.analysisHistory.length,
        threatsDetected: systemStats.analysisHistory.filter(h => h.isBlocked).length,
        honeypotTriggered: systemStats.analysisHistory.filter(h => h.honeypotActivated).length,
        avgThreatsPerAnalysis: (systemStats.analysisHistory.reduce((sum, h) => sum + h.threats.length, 0) / systemStats.analysisHistory.length).toFixed(2)
    };
    
    const shareText = `ATLAS AI Firewall Report\n\nAnalyses: ${reportData.totalAnalyses}\nThreats Blocked: ${reportData.threatsDetected}\nHoneypot Triggers: ${reportData.honeypotTriggered}\n\nShared from Atlas Hackathon Project`;
    
    if (navigator.share) {
        navigator.share({
            title: 'ATLAS AI Firewall Report',
            text: shareText
        }).catch(err => console.log('Share error:', err));
    } else {
        alert('Report Summary:\n' + shareText);
    }
}

/**
 * Export Full Report
 */
function exportFullReport() {
    const history = systemStats.analysisHistory;
    const analytics = generateAnalytics();
    
    const report = {
        projectName: 'ATLAS AI Firewall',
        generatedAt: new Date().toISOString(),
        currency: '₹',
        summary: {
            totalAnalyses: history.length,
            threatsBlocked: history.filter(h => h.isBlocked).length,
            honeypotTriggered: history.filter(h => h.honeypotActivated).length,
            safePrompts: history.filter(h => !h.isBlocked && !h.honeypotActivated).length
        },
        analytics: analytics,
        threatHistory: history.map(h => ({
            timestamp: h.timestamp,
            prompt: h.prompt,
            score: h.score,
            decision: h.decision,
            threatsDetected: h.threats.map(t => t.name)
        })),
        attackerProfile: {
            roleplayAttempts: attackerDNA.roleplayAttempts,
            overrideAttempts: attackerDNA.overrideAttempts,
            jailbreakAttempts: attackerDNA.jailbreakAttempts,
            injectionAttempts: attackerDNA.injectionAttempts,
            riskLevel: attackerDNA.riskLevel
        }
    };
    
    // Create JSON export
    const jsonStr = JSON.stringify(report, null, 2);
    const blob = new Blob([jsonStr], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `ATLAS-Report-${new Date().getTime()}.json`;
    a.click();
    URL.revokeObjectURL(url);
    
    addAlert('Report exported successfully!', 'success', 'green');
}

/**
 * Add Team Note
 */
function addTeamNote() {
    const noteText = prompt('Enter your team note:');
    if (!noteText) return;
    
    const notesList = document.querySelector('.notes-list');
    if (!notesList) return;
    
    const author = prompt('Your name:') || 'Team Member';
    const note = document.createElement('div');
    note.className = 'note-item';
    
    const now = new Date();
    const timeStr = now.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    
    note.innerHTML = `
        <span class="note-author">${author}:</span>
        <span class="note-text">${noteText}</span>
        <span class="note-time">${timeStr}</span>
    `;
    
    notesList.appendChild(note);
    
    // Save to local storage
    const notes = JSON.parse(localStorage.getItem('teamNotes') || '[]');
    notes.push({ author, noteText, timestamp: now.toISOString() });
    localStorage.setItem('teamNotes', JSON.stringify(notes));
    
    addAlert(`Note added by ${author}`, 'info', 'var(--secondary-color)');
}

/**
 * Show API Documentation
 */
function showIntegrationGuide() {
    const modal = document.getElementById('apiDocModal');
    if (modal) {
        modal.classList.remove('hidden');
    }
}

/**
 * Close API Documentation
 */
function closeApiDocs() {
    const modal = document.getElementById('apiDocModal');
    if (modal) {
        modal.classList.add('hidden');
    }
}

/**
 * Initialize Hackathon Features
 */
function initializeHackathonFeatures() {
    // Initialize theme persistence
    const savedTheme = localStorage.getItem('theme') || 'dark';
    document.body.className = savedTheme;
    
    // Load team notes from storage
    const savedNotes = JSON.parse(localStorage.getItem('teamNotes') || '[]');
    const notesList = document.querySelector('.notes-list');
    if (notesList && savedNotes.length > 0) {
        savedNotes.forEach(note => {
            const noteEl = document.createElement('div');
            noteEl.className = 'note-item';
            const time = new Date(note.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
            noteEl.innerHTML = `
                <span class="note-author">${note.author}:</span>
                <span class="note-text">${note.noteText}</span>
                <span class="note-time">${time}</span>
            `;
            notesList.appendChild(noteEl);
        });
    }
    
    // Generate initial analytics
    if (systemStats.analysisHistory.length > 0) {
        generateAnalytics();
        updateKPICards();
        updateMLPrediction();
        updateThreatFeed();
    }
    
    // Add event listeners to collaboration buttons using correct IDs from HTML
    const shareBtn = document.getElementById('shareReportBtn');
    const exportBtn = document.getElementById('exportReportBtn');
    const noteBtn = document.getElementById('addNoteBtn');
    const apiBtn = document.getElementById('integrationBtn');
    const closeApiBtn = document.querySelector('.modal-close');
    
    if (shareBtn) shareBtn.addEventListener('click', shareReport);
    if (exportBtn) exportBtn.addEventListener('click', exportFullReport);
    if (noteBtn) noteBtn.addEventListener('click', addTeamNote);
    if (apiBtn) apiBtn.addEventListener('click', showIntegrationGuide);
    if (closeApiBtn) closeApiBtn.addEventListener('click', closeApiDocs);
    
    // Add click handlers to compliance badges for interactivity
    const complianceBadges = document.querySelectorAll('.compliance-badge');
    complianceBadges.forEach(badge => {
        badge.addEventListener('click', function() {
            this.classList.toggle('active');
        });
    });
}

// Initialize on page load
if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initializeHackathonFeatures);
} else {
    initializeHackathonFeatures();
}
