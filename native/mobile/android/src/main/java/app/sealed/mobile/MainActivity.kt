package app.sealed.mobile

import android.net.ConnectivityManager
import android.net.Network
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ProcessLifecycleOwner
import java.io.File

/**
 * Native Android Jetpack Compose shell for Sealed V2.
 * - Sets FLAG_SECURE to prevent screenshots/app-switcher previews.
 * - Automatically locks the native SQLCipher vault on background via ProcessLifecycleOwner.
 * - Monitors network interruption state cleanly without activating messaging while Gates D & G stay closed.
 */
class MainActivity : ComponentActivity() {
    private var vault: NativeVaultClient? = null
    private val unlockedState = mutableStateOf(false)
    private val statusJsonState = mutableStateOf("")
    private val contactsJsonState = mutableStateOf("[]")
    private val devicesJsonState = mutableStateOf("[]")
    private val networkOnlineState = mutableStateOf(true)
    private val errorState = mutableStateOf<String?>(null)

    private val bgObserver = object : DefaultLifecycleObserver {
        override fun onStop(owner: LifecycleOwner) {
            lockVault()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )
        ProcessLifecycleOwner.get().lifecycle.addObserver(bgObserver)

        val cm = getSystemService(ConnectivityManager::class.java)
        cm?.registerDefaultNetworkCallback(object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                runOnUiThread { networkOnlineState.value = true }
            }
            override fun onLost(network: Network) {
                runOnUiThread { networkOnlineState.value = false }
            }
        })

        val vaultRoot = File(filesDir, "sealed-v2-account").absolutePath

        setContent {
            MaterialTheme {
                SealedAndroidScreen(
                    unlocked = unlockedState.value,
                    online = networkOnlineState.value,
                    statusJson = statusJsonState.value,
                    contactsJson = contactsJsonState.value,
                    devicesJson = devicesJsonState.value,
                    error = errorState.value,
                    onUnlockOrCreate = { pass -> unlockOrCreate(vaultRoot, pass) },
                    onLock = { lockVault() },
                    onAddContact = { peer, label ->
                        if (vault?.upsertContact(peer, label, false) == true) {
                            refreshState()
                        } else {
                            errorState.value = "Invalid 64-hex peer ID or locked vault"
                        }
                    }
                )
            }
        }
    }

    private fun unlockOrCreate(vaultRoot: String, pass: String) {
        val bytes = pass.toByteArray(Charsets.UTF_8)
        try {
            val existing = vault
            if (existing != null) {
                if (!existing.unlock(bytes)) {
                    errorState.value = "Authentication failed"
                    return
                }
            } else {
                val wrapped = File(vaultRoot, "keys/wrapped.bin")
                vault = if (wrapped.exists()) {
                    NativeVaultClient.open(vaultRoot, bytes)
                } else {
                    NativeVaultClient.create(vaultRoot, bytes, "android-device")
                }
                if (vault == null) {
                    errorState.value = "Failed to unlock/create vault"
                    return
                }
            }
            errorState.value = null
            refreshState()
        } finally {
            bytes.fill(0)
        }
    }

    private fun lockVault() {
        vault?.lock()
        unlockedState.value = false
        statusJsonState.value = ""
        contactsJsonState.value = "[]"
        devicesJsonState.value = "[]"
    }

    private fun refreshState() {
        val v = vault
        if (v == null || !v.isUnlocked) {
            lockVault()
            return
        }
        unlockedState.value = true
        statusJsonState.value = v.statusJson().orEmpty()
        contactsJsonState.value = v.contactsJson().orEmpty()
        devicesJsonState.value = v.devicesJson().orEmpty()
    }

    override fun onDestroy() {
        ProcessLifecycleOwner.get().lifecycle.removeObserver(bgObserver)
        vault?.close()
        vault = null
        super.onDestroy()
    }
}

@Composable
private fun SealedAndroidScreen(
    unlocked: Boolean,
    online: Boolean,
    statusJson: String,
    contactsJson: String,
    devicesJson: String,
    error: String?,
    onUnlockOrCreate: (String) -> Unit,
    onLock: () -> Unit,
    onAddContact: (String, String) -> Unit
) {
    var pass by remember { mutableStateOf("") }
    var peer by remember { mutableStateOf("") }
    var label by remember { mutableStateOf("") }

    Surface(modifier = Modifier.fillMaxSize()) {
        Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text("Sealed V2 — Pure Post-Quantum", style = MaterialTheme.typography.headlineSmall)
            if (!online) {
                Text("Offline — local encrypted vault mode", color = MaterialTheme.colorScheme.error)
            }
            if (!unlocked) {
                Text("SLWK v2 Argon2id + SQLCipher v6 • Locks automatically on background")
                OutlinedTextField(
                    value = pass,
                    onValueChange = { pass = it },
                    label = { Text("Account Passphrase") },
                    visualTransformation = PasswordVisualTransformation(),
                    modifier = Modifier.fillMaxWidth()
                )
                Button(onClick = {
                    val p = pass
                    pass = ""
                    onUnlockOrCreate(p)
                }) { Text("Unlock / Create Vault") }
            } else {
                Text("Vault Status: $statusJson", style = MaterialTheme.typography.bodySmall)
                Text("Contacts: $contactsJson", style = MaterialTheme.typography.bodySmall)
                Text("Devices: $devicesJson", style = MaterialTheme.typography.bodySmall)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(value = peer, onValueChange = { peer = it }, label = { Text("Peer 64-hex") }, modifier = Modifier.weight(1f))
                    OutlinedTextField(value = label, onValueChange = { label = it }, label = { Text("Label") }, modifier = Modifier.weight(1f))
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = { onAddContact(peer, label); peer = ""; label = "" }) { Text("Add Contact") }
                    Button(onClick = {}, enabled = false) { Text("Send (Gates D & G Closed)") }
                    OutlinedButton(onClick = onLock) { Text("Lock") }
                }
            }
            if (error != null) {
                Text(error, color = MaterialTheme.colorScheme.error)
            }
        }
    }
}
