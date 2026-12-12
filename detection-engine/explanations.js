const CATEGORY_NAMES = {
    PROCESS: 'process threat',
    NETWORK: 'network threat',
    LOGIN: 'authentication anomaly',
    FILE: 'protected-file integrity',
    MALWARE: 'malware indicator',
    BEHAVIOR: 'behavioural anomaly'
};

function deterministicExplanation({ title, category, matchedRules, evidence, deviceName }) {
    const ruleText = matchedRules.length
        ? `Matched rules: ${matchedRules.map((rule) => `${rule.ruleId} (${rule.name})`).join(', ')}.`
        : 'No detection rule matched.';
    const evidenceText = evidence.length
        ? evidence.map((item) => item.description).join(' ')
        : 'No structured supporting evidence was available.';
    return `${title} on ${deviceName || 'the monitored device'} was identified as ${CATEGORY_NAMES[category] || 'suspicious activity'}. ${ruleText} ${evidenceText}`;
}

async function explainThreat(details) {
    if (process.env.LLM_API_URL && process.env.LLM_API_KEY && process.env.LLM_MODEL) {
        try {
            const response = await fetch(process.env.LLM_API_URL, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    Authorization: `Bearer ${process.env.LLM_API_KEY}`
                },
                body: JSON.stringify({
                    model: process.env.LLM_MODEL,
                    messages: [
                        {
                            role: 'system',
                            content: 'Generate a concise cybersecurity investigation summary strictly from the supplied evidence. Never invent evidence, malware confirmation, or actions performed.'
                        },
                        { role: 'user', content: JSON.stringify(details) }
                    ],
                    temperature: 0
                }),
                redirect: 'error'
            });
            if (response.ok) {
                const payload = await response.json();
                const content = payload.choices?.[0]?.message?.content;
                if (typeof content === 'string' && content.trim()) return content.trim().slice(0, 4000);
            }
        } catch (error) {
            console.error('[DETECTION] LLM explanation unavailable:', error.message);
        }
    }
    return deterministicExplanation(details);
}

module.exports = { explainThreat, deterministicExplanation };
