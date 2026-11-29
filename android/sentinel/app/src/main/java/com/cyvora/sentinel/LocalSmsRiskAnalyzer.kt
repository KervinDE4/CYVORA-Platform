package com.cyvora.sentinel
data class LocalSmsAssessment(val score: Int, val reasons: List<String>) { val shouldWarn: Boolean get() = score >= 35 }
object LocalSmsRiskAnalyzer {
 private val urlPattern = Regex("https?://[^\\s]+|www\\.[^\\s]+", RegexOption.IGNORE_CASE)
 private val patterns = listOf(
  Regex("\\b(urgent|immediately|act now|final warning|today only)\\b", RegexOption.IGNORE_CASE),
  Regex("\\b(account (will be|has been) (blocked|suspended|closed))\\b", RegexOption.IGNORE_CASE),
  Regex("\\b(verify|confirm|update) (your )?(account|details|identity)\\b", RegexOption.IGNORE_CASE),
  Regex("\\b(send|share|provide|enter) (your )?(pin|password|otp|one[- ]time code)\\b", RegexOption.IGNORE_CASE)
 )
 fun assess(message: String): LocalSmsAssessment {
  val reasons = mutableListOf<String>(); var score = 0
  if (urlPattern.containsMatchIn(message)) { score += 25; reasons += "Contains a web link. Check the destination carefully." }
  patterns.forEachIndexed { index, pattern -> if (pattern.containsMatchIn(message)) {
   score += if (index == 3) 45 else 20
   reasons += listOf("Uses urgency or pressure language.","Claims an account will be blocked or suspended.","Requests account or identity verification.","Appears to request a PIN, password or one-time code.")[index]
  } }
  return LocalSmsAssessment(score.coerceAtMost(100), reasons.distinct())
 }
}
