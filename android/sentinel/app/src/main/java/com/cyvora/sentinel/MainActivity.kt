package com.cyvora.sentinel
import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView

class MainActivity : Activity() {
 private lateinit var status: TextView
 override fun onCreate(savedInstanceState: Bundle?) {
  super.onCreate(savedInstanceState)
  if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
   requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 100)
  }
  val layout = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(48,64,48,48) }
  layout.addView(TextView(this).apply { text = "CYVORA SENTINEL"; textSize = 26f })
  layout.addView(TextView(this).apply { text = "Personal SMS threat protection"; textSize = 16f; setPadding(0,12,0,16) })
  layout.addView(TextView(this).apply { text = "With your permission, Sentinel reads the visible notification previews from supported SMS apps and checks them on this device. Message content is not uploaded in this prototype. Notification access can expose other app notifications to this service, so only enable it if you understand and accept this monitoring."; textSize = 14f; setPadding(0,0,0,24) })
  status = TextView(this).apply { textSize = 16f }
  layout.addView(status)
  layout.addView(Button(this).apply { text = "Enable SMS notification monitoring"; setOnClickListener { startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS)) } })
  layout.addView(Button(this).apply { text = "Refresh protection status"; setOnClickListener { updateStatus() } })
  setContentView(layout)
  updateStatus()
 }
 override fun onResume() { super.onResume(); if (::status.isInitialized) updateStatus() }
 private fun updateStatus() {
  val enabled = Settings.Secure.getString(contentResolver, "enabled_notification_listeners")?.contains(packageName) == true
  status.text = if (enabled) "Notification access is enabled. Sentinel checks supported SMS notifications on this device."
  else "Protection is not active. Enable notification access to begin local SMS screening."
 }
}
