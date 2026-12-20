// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors
//
// Reference snippets for the Android shell. These are not yet wired into a
// Gradle project (no Android toolchain in this repository's local gate); copy
// them into the React Native Android app module when building a release.

package app.bearwarden.mobile.security

import android.app.Activity
import android.os.Bundle
import android.view.WindowManager
import android.widget.Toast

/**
 * Base activity that blocks screenshots and screen recording of the vault UI.
 * FLAG_SECURE also blanks the app preview in the recent-apps switcher.
 */
open class SecureActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE,
        )
    }
}

/**
 * Warn before the master password is typed with a third-party keyboard that
 * may learn or upload keystrokes. Pass the current InputMethodManager id.
 */
fun warnIfThirdPartyKeyboard(activity: Activity, imePackage: String) {
    val trusted = setOf(
        "com.google.android.inputmethod.latin",
        "com.android.inputmethod.latin",
        "com.samsung.android.honeyboard",
    )
    if (imePackage !in trusted) {
        Toast.makeText(
            activity,
            "Third-party keyboard detected. Use the system keyboard for your master password.",
            Toast.LENGTH_LONG,
        ).show()
    }
}

object RemoteWipe {
    /**
     * Clear local vault ciphertext, sync metadata, cached tokens, and any
     * biometric-wrapped account key. Server-side data is deleted separately
     * from the hosted account.
     */
    fun wipeLocal(storage: android.content.SharedPreferences, keystoreAlias: String) {
        storage.edit().clear().apply()
        try {
            val keyStore = java.security.KeyStore.getInstance("AndroidKeyStore")
            keyStore.load(null)
            if (keyStore.containsAlias(keystoreAlias)) {
                keyStore.deleteEntry(keystoreAlias)
            }
        } catch (_: Exception) {
            // Best effort: deleting the app's private data also removes keys.
        }
    }
}

/**
 * Biometric quick-unlock should protect a randomly generated device key in
 * Android Keystore with setUserAuthenticationRequired(true), and that device
 * key wraps the vault's account key. The master password itself is never
 * stored; biometric failure falls back to the master password.
 */
object KeychainPolicy {
    const val KEY_ALIAS = "bearwarden.device-key.v1"
    const val KEY_STORE = "bearwarden.vault"
}
