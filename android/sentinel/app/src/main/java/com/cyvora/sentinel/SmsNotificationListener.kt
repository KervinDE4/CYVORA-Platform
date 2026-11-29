package com.cyvora.sentinel
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.os.Build
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification

class SmsNotificationListener : NotificationListenerService() {
 companion object {
  private const val CHANNEL_ID = "cyvora_sentinel_warnings"
  private const val WARNING_ID = 7301
  private val SMS_PACKAGES = setOf("com.google.android.apps.messaging","com.samsung.android.messaging","com.android.messaging","com.android.mms","com.miui.mms")
 }
 override fun onListenerConnected() { super.onListenerConnected(); createWarningChannel() }
 override fun onNotificationPosted(sbn: StatusBarNotification) {
  if (sbn.packageName !in SMS_PACKAGES || sbn.packageName == packageName) return
  val extras = sbn.notification.extras ?: return
  val sender = extras.getCharSequence(Notification.EXTRA_TITLE)?.toString().orEmpty()
  val text = extras.getCharSequence(Notification.EXTRA_BIG_TEXT)?.toString()?.takeIf { it.isNotBlank() }
   ?: extras.getCharSequence(Notification.EXTRA_TEXT)?.toString().orEmpty()
  if (text.isBlank()) return
  // Message content stays on-device: no logging, persistence, or upload in this MVP.
  val assessment = LocalSmsRiskAnalyzer.assess(text)
  if (!assessment.shouldWarn) return
  val reasons = assessment.reasons.take(2).joinToString(" ")
  val level = if (assessment.score >= 70) "Potential high-risk scam message" else "Suspicious SMS message"
  val builder = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(this, CHANNEL_ID) else {
   @Suppress("DEPRECATION") Notification.Builder(this)
  }
  val warning = builder.setSmallIcon(android.R.drawable.ic_dialog_alert)
   .setContentTitle("CYVORA Sentinel: " + level)
   .setContentText((if (sender.isBlank()) "An SMS message" else sender) + " — " + reasons)
   .setStyle(Notification.BigTextStyle().bigText((if (sender.isBlank()) "An SMS message" else sender) + ". " + reasons + " Do not open links or share credentials unless independently verified."))
   .setAutoCancel(true).build()
  getSystemService(NotificationManager::class.java).notify(WARNING_ID, warning)
 }
 private fun createWarningChannel() {
  if (Build.VERSION.SDK_INT >= 26) {
   val channel = NotificationChannel(CHANNEL_ID,"CYVORA security warnings",NotificationManager.IMPORTANCE_HIGH)
   channel.description = "Warnings about suspicious SMS notification content"
   getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
  }
 }
}
