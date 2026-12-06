/**
 * Shared JSDoc type definitions for ScamShield's backend engine, API contracts,
 * telemetry, and configuration. Runtime-free ESM comments so zero build step is needed.
 */

/** @typedef {'message' | 'email' | 'url' | 'offer' | 'social_engineering'} InputType */
/** @typedef {'Low signals' | 'Caution' | 'High risk'} VerdictCategory */
/** @typedef {'low' | 'medium' | 'high' | 'critical'} SignalSeverity */
/** @typedef {'local_rules' | 'url_reputation' | 'vision_ai' | 'ai_contextual'} SignalSource */
/** @typedef {'none' | 'low' | 'medium' | 'high'} SignalConfidence */
/** @typedef {'unavailable' | 'unknown' | 'clean' | 'suspicious' | 'malicious'} ReputationStatus */
/** @typedef {'local_rules' | 'hybrid_ai' | 'local_fallback'} AnalysisMode */

/**
 * @typedef {Object} AssessmentSignal
 * @property {string} title
 * @property {string} whyRisky
 * @property {SignalSeverity} severity
 * @property {string} category
 * @property {SignalSource} source
 * @property {'low' | 'medium' | 'high'} confidence
 */

/**
 * @typedef {Object} VisualSignal
 * @property {string} tactic
 * @property {string} title
 * @property {string} whyRisky
 * @property {SignalSeverity} severity
 * @property {'visual_tactic'} category
 * @property {'vision_ai'} source
 * @property {'low' | 'medium' | 'high'} confidence
 */

/**
 * @typedef {Object} InspectedUrlSummary
 * @property {string} defangedUrl
 * @property {string} hostname
 * @property {boolean} isTrusted
 * @property {number} signalCount
 */

/**
 * @typedef {Object} ReputationReport
 * @property {ReputationStatus} status
 * @property {string} provider
 * @property {SignalConfidence} confidence
 * @property {string | null} normalizedUrl
 * @property {string | null} rejectedReason
 * @property {string[]} matchedThreats
 * @property {string} reason
 * @property {string} [checkedAt]
 * @property {string | null} [errorCode]
 * @property {boolean} [cached]
 */

/**
 * @typedef {Object} ReputationReportSummaryItem
 * @property {string} defangedUrl
 * @property {ReputationStatus} status
 * @property {string} provider
 * @property {SignalConfidence} confidence
 * @property {string} reason
 * @property {string[]} matchedThreats
 * @property {string | null} rejectedReason
 */

/**
 * @typedef {Object} ReputationSummary
 * @property {string} provider
 * @property {ReputationStatus | 'not_applicable'} overallStatus
 * @property {number} checkedCount
 * @property {ReputationReportSummaryItem[]} reports
 * @property {string} safetyNote
 */

/**
 * @typedef {Object} LocalAssessmentResult
 * @property {number} score
 * @property {VerdictCategory} category
 * @property {string} explanation
 * @property {string} disclaimer
 * @property {AssessmentSignal[]} signals
 * @property {AssessmentSignal[]} localSignals
 * @property {AssessmentSignal[]} reputationSignals
 * @property {string[]} recommendations
 * @property {InspectedUrlSummary[]} inspectedUrls
 * @property {string[]} rawCandidates
 * @property {string | null} sensitiveDataWarning
 * @property {AnalysisMode} analysisMode
 * @property {boolean} aiUsed
 * @property {boolean} [aiFallback]
 */

/**
 * @typedef {Object} AssessmentResult
 * @property {number} score
 * @property {VerdictCategory} category
 * @property {string} explanation
 * @property {string} disclaimer
 * @property {(AssessmentSignal | VisualSignal)[]} signals
 * @property {AssessmentSignal[]} localSignals
 * @property {AssessmentSignal[]} reputationSignals
 * @property {VisualSignal[]} [visualSignals]
 * @property {string[]} recommendations
 * @property {InspectedUrlSummary[]} inspectedUrls
 * @property {ReputationSummary} [reputationSummary]
 * @property {string | null} sensitiveDataWarning
 * @property {AnalysisMode} analysisMode
 * @property {boolean} aiUsed
 * @property {boolean} [aiFallback]
 */

/**
 * @typedef {Object} AssessmentRequestBody
 * @property {InputType} inputType
 * @property {string} content
 * @property {VisualSignal[]} [visualSignals]
 */

/**
 * @typedef {Object} FeedbackRequestBody
 * @property {'helpful' | 'false_positive' | 'false_negative'} rating
 * @property {InputType} inputType
 * @property {number} score
 * @property {VerdictCategory} category
 * @property {true} consentGiven
 * @property {boolean} includeContent
 * @property {boolean} contentIncluded
 * @property {string | null} content
 */

/**
 * @typedef {FeedbackRequestBody & { moderationNote: string, publiclyListed: false }} FeedbackModerationResult
 */

/**
 * @typedef {Object} ImageExtractResponse
 * @property {{ format: string, mimeType: string, width: number, height: number, originalBytes: number, strippedBytes: number, metadataStripped: boolean, removedMetadataTypes: string[], retained: boolean }} imageInfo
 * @property {string} extractedText
 * @property {VisualSignal[]} visualSignals
 * @property {'completed' | 'fallback' | 'unavailable'} ocrStatus
 * @property {string} ocrNotice
 * @property {string} accuracyDisclaimer
 * @property {string | null} sensitiveDataWarning
 */

/**
 * @typedef {Object} HealthResponse
 * @property {'ok'} status
 * @property {string} service
 * @property {boolean} aiConfigured
 * @property {string} reputationProvider
 * @property {boolean} reputationConfigured
 * @property {boolean} feedbackEnabled
 * @property {number} imageUploadMaxBytes
 * @property {boolean} ocrConfigured
 * @property {number} maxInputLength
 */

/**
 * @typedef {Object} LatencySummary
 * @property {number} count
 * @property {number} avgMs
 * @property {number} p95Ms
 * @property {number} maxMs
 */

/**
 * @typedef {Object} MetricsSnapshot
 * @property {string} startedAt
 * @property {{ total: number, byCategory: { lowSignals: number, caution: number, highRisk: number }, byInputType: Record<InputType, number> }} assessments
 * @property {{ localRules: number, hybridAi: number, localFallback: number, aiFallbackRate: number }} analysisModes
 * @property {{ totalLookups: number, byStatus: Record<ReputationStatus, number>, timeouts: number, errors: number, blockedUnsafeUrls: number, failureRate: number }} reputation
 * @property {{ total: number, helpful: number, falsePositive: number, falseNegative: number, withContentOptIn: number, moderationRejected: number, falsePositiveRate: number, falseNegativeRate: number }} feedback
 * @property {{ total: number, completedOcr: number, fallbackOrUnavailable: number, rejected: number, visualSignalsDetected: number }} images
 * @property {{ totalApiRequests: number, validation4xx: number, rateLimited429: number, internal5xx: number, errorRate: number }} errors
 * @property {{ apiMs: LatencySummary, analysisMs: LatencySummary, localEngineMs: LatencySummary }} latency
 */

/**
 * @typedef {Object} AppConfig
 * @property {number} port
 * @property {string} host
 * @property {number} maxInputLength
 * @property {number} maxBodyBytes
 * @property {number} maxImageBytes
 * @property {number} maxImageRequestBytes
 * @property {string} ocrEndpoint
 * @property {string} ocrApiKey
 * @property {number} ocrTimeoutMs
 * @property {boolean} imageVisionAiEnabled
 * @property {string[]} allowedOrigins
 * @property {number} rateLimitWindowMs
 * @property {number} rateLimitMaxRequests
 * @property {number} feedbackRateLimitMaxRequests
 * @property {boolean} feedbackEnabled
 * @property {string} metricsToken
 * @property {string} openAiApiKey
 * @property {string} openAiModel
 * @property {number} openAiTimeoutMs
 * @property {'disabled' | 'google_safe_browsing' | 'virustotal' | 'custom_json'} urlReputationProvider
 * @property {string} urlReputationApiKey
 * @property {string} urlReputationEndpoint
 * @property {number} urlReputationTimeoutMs
 * @property {number} [urlReputationMaxRetries]
 * @property {boolean} strictConfig
 */

/**
 * @typedef {Object} EnvValidationResult
 * @property {boolean} valid
 * @property {string[]} errors
 * @property {string[]} warnings
 */

export {};
