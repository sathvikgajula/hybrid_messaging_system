package app.sealed.mobile

import android.Manifest
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.Network
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ProcessLifecycleOwner
import java.io.File

private enum class SealedAppearance(val label: String) {
    SYSTEM("System"),
    LIGHT("Light"),
    DARK("Dark")
}

// Sealed V3 Obsidian Dark & Alabaster Light + Iris Accent (zero WhatsApp teal/green)
private val SealedDarkColors = darkColorScheme(
    primary = Color(0xFF8B9DFA),
    onPrimary = Color(0xFF0E1018),
    primaryContainer = Color(0xFF222742),
    onPrimaryContainer = Color(0xFFF1F3F7),
    background = Color(0xFF101114),
    onBackground = Color(0xFFF1F3F7),
    surface = Color(0xFF1B1D23),
    onSurface = Color(0xFFF1F3F7),
    surfaceVariant = Color(0xFF23262F),
    onSurfaceVariant = Color(0xFF9AA2B2),
    outline = Color(0xFF363C4A),
    error = Color(0xFFEF4444),
    onError = Color(0xFFFFFFFF)
)

private val SealedLightColors = lightColorScheme(
    primary = Color(0xFF4F5BD5),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFECEEFD),
    onPrimaryContainer = Color(0xFF111318),
    background = Color(0xFFF3F4F6),
    onBackground = Color(0xFF111318),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF111318),
    surfaceVariant = Color(0xFFF9FAFB),
    onSurfaceVariant = Color(0xFF525A6B),
    outline = Color(0xFFCDD3DF),
    error = Color(0xFFDC2626),
    onError = Color(0xFFFFFFFF)
)

/**
 * Native Android Jetpack Compose shell for Sealed V3.
 * - Sets FLAG_SECURE to prevent screenshots/app-switcher previews.
 * - Automatically locks the native SQLCipher vault on background via ProcessLifecycleOwner.
 * - Aligns with Sealed Obsidian Dark / Alabaster Light + Iris design system (global Light/Dark/System).
 * - Preserves production security Gates D & G closed (zero INTERNET permission requested).
 */
class MainActivity : ComponentActivity() {
    private var vault: NativeVaultClient? = null
    private val unlockedState = mutableStateOf(false)
    private val statusJsonState = mutableStateOf("")
    private val contactsJsonState = mutableStateOf("[]")
    private val devicesJsonState = mutableStateOf("[]")
    private val networkOnlineState = mutableStateOf(true)
    private val errorState = mutableStateOf<String?>(null)
    private val appearanceState = mutableStateOf(SealedAppearance.SYSTEM)
    private val micPermState = mutableStateOf("Not requested")
    private val camPermState = mutableStateOf("Not requested")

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

        val prefs = getSharedPreferences("sealed_ui_prefs", MODE_PRIVATE)
        val savedTheme = prefs.getString("appearance", SealedAppearance.SYSTEM.name)
        appearanceState.value = runCatching {
            SealedAppearance.valueOf(savedTheme ?: SealedAppearance.SYSTEM.name)
        }.getOrDefault(SealedAppearance.SYSTEM)

        refreshMediaPermissions()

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
            val useDark = when (appearanceState.value) {
                SealedAppearance.SYSTEM -> isSystemInDarkTheme()
                SealedAppearance.LIGHT -> false
                SealedAppearance.DARK -> true
            }
            MaterialTheme(colorScheme = if (useDark) SealedDarkColors else SealedLightColors) {
                SealedAndroidScreen(
                    unlocked = unlockedState.value,
                    online = networkOnlineState.value,
                    appearance = appearanceState.value,
                    micPerm = micPermState.value,
                    camPerm = camPermState.value,
                    statusJson = statusJsonState.value,
                    contactsJson = contactsJsonState.value,
                    devicesJson = devicesJsonState.value,
                    error = errorState.value,
                    onAppearanceChange = { next ->
                        appearanceState.value = next
                        prefs.edit().putString("appearance", next.name).apply()
                    },
                    onUnlockOrCreate = { pass -> unlockOrCreate(vaultRoot, pass) },
                    onLock = { lockVault() },
                    onRefreshPerms = { refreshMediaPermissions() },
                    peerNumber = { peer -> vault?.peerNumber(peer) },
                    onVerify = { peer, digits, changed ->
                        val verified = vault?.confirmPeer(peer, digits, changed) == true
                        errorState.value = if (verified) null else "Verification failed. Check all 60 digits."
                        refreshState()
                        verified
                    },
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

    override fun onResume() {
        super.onResume()
        refreshMediaPermissions()
    }

    private fun refreshMediaPermissions() {
        micPermState.value = if (ContextCompat.checkSelfPermission(this, Manifest.permission.RECORD_AUDIO) ==
            PackageManager.PERMISSION_GRANTED
        ) "Allowed" else "Not granted (calls disabled while Gates D/G closed)"
        camPermState.value = if (ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) ==
            PackageManager.PERMISSION_GRANTED
        ) "Allowed" else "Not granted (calls disabled while Gates D/G closed)"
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
    appearance: SealedAppearance,
    micPerm: String,
    camPerm: String,
    statusJson: String,
    contactsJson: String,
    devicesJson: String,
    error: String?,
    onAppearanceChange: (SealedAppearance) -> Unit,
    onUnlockOrCreate: (String) -> Unit,
    onLock: () -> Unit,
    onRefreshPerms: () -> Unit,
    peerNumber: (String) -> String?,
    onVerify: (String, String, Boolean) -> Boolean,
    onAddContact: (String, String) -> Unit
) {
    var pass by remember { mutableStateOf("") }
    var peer by remember { mutableStateOf("") }
    var label by remember { mutableStateOf("") }
    var selectedTab by remember { mutableIntStateOf(0) }

    Surface(
        modifier = Modifier.fillMaxSize(),
        color = MaterialTheme.colorScheme.background
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            // Global top bar with truthful connectivity + global Appearance switcher
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column {
                    Text(
                        "Sealed",
                        style = MaterialTheme.typography.headlineSmall,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        if (online) "Local vault · Network available" else "Offline · Local encrypted vault only",
                        style = MaterialTheme.typography.labelMedium,
                        color = if (online) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    SealedAppearance.entries.forEach { mode ->
                        val active = (appearance == mode)
                        FilterChip(
                            selected = active,
                            onClick = { onAppearanceChange(mode) },
                            label = { Text(mode.label, style = MaterialTheme.typography.labelSmall) }
                        )
                    }
                }
            }

            if (!unlocked) {
                ElevatedCard(modifier = Modifier.fillMaxWidth()) {
                    Column(
                        modifier = Modifier.padding(18.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        Text(
                            "Post-Quantum Encrypted Vault",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.SemiBold
                        )
                        Text(
                            "SLWK v2 Argon2id + SQLCipher schema 10 · FLAG_SECURE enabled · Automatic background lock",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        OutlinedTextField(
                            value = pass,
                            onValueChange = { pass = it },
                            label = { Text("Account Passphrase") },
                            visualTransformation = PasswordVisualTransformation(),
                            modifier = Modifier.fillMaxWidth(),
                            singleLine = true
                        )
                        Button(
                            onClick = {
                                val p = pass
                                pass = ""
                                onUnlockOrCreate(p)
                            },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text("Unlock / Create Vault")
                        }
                        Text(
                            "Production messaging Gates D & G remain closed on mobile. No INTERNET permission requested.",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            } else {
                TabRow(selectedTabIndex = selectedTab) {
                    Tab(selected = selectedTab == 0, onClick = { selectedTab = 0 }, text = { Text("Contacts") })
                    Tab(selected = selectedTab == 1, onClick = { selectedTab = 1 }, text = { Text("Devices") })
                    Tab(selected = selectedTab == 2, onClick = { selectedTab = 2 }, text = { Text("Security") })
                }

                when (selectedTab) {
                    0 -> {
                        ElevatedCard(modifier = Modifier.fillMaxWidth()) {
                            Column(
                                modifier = Modifier.padding(16.dp),
                                verticalArrangement = Arrangement.spacedBy(10.dp)
                            ) {
                                Text("Contacts", style = MaterialTheme.typography.titleMedium)
                                val rows = remember(contactsJson) {
                                    runCatching { org.json.JSONArray(contactsJson) }.getOrNull()
                                }
                                if (rows == null) {
                                    Text("Contacts unavailable")
                                } else {
                                    for (i in 0 until rows.length()) {
                                        val contact = rows.getJSONObject(i)
                                        val id = contact.getString("peer")
                                        val changed = contact.optBoolean("key_changed")
                                        val pinned = contact.optBoolean("identity_pinned")
                                        val status = when {
                                            changed -> "Key changed. New sends held."
                                            pinned && contact.optString("trust") == "local" -> "Verified locally"
                                            else -> "Unverified"
                                        }
                                        Text(contact.getString("label") + " · " + status)
                                        Text(id, style = MaterialTheme.typography.bodySmall)
                                        if (pinned) key(id, changed) {
                                            var number by remember { mutableStateOf<String?>(null) }
                                            var digits by remember { mutableStateOf("") }
                                            TextButton(onClick = { number = peerNumber(id) }) {
                                                Text("Compare original safety number")
                                            }
                                            number?.let { original ->
                                                Text(original, fontFamily = FontFamily.Monospace)
                                                OutlinedTextField(
                                                    value = digits,
                                                    onValueChange = { digits = it },
                                                    label = { Text("60 digits from the other device") }
                                                )
                                                Button(onClick = {
                                                    if (onVerify(id, digits, changed)) number = null
                                                    digits = ""
                                                }) { Text("Verify original key") }
                                            }
                                        }
                                    }
                                }
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    OutlinedTextField(
                                        value = peer,
                                        onValueChange = { peer = it },
                                        label = { Text("Peer 64-hex") },
                                        modifier = Modifier.weight(1f),
                                        singleLine = true
                                    )
                                    OutlinedTextField(
                                        value = label,
                                        onValueChange = { label = it },
                                        label = { Text("Label") },
                                        modifier = Modifier.weight(1f),
                                        singleLine = true
                                    )
                                }
                                Button(onClick = {
                                    onAddContact(peer, label)
                                    peer = ""
                                    label = ""
                                }) {
                                    Text("Add Contact")
                                }
                            }
                        }
                    }
                    1 -> {
                        ElevatedCard(modifier = Modifier.fillMaxWidth()) {
                            Column(
                                modifier = Modifier.padding(16.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Text("Linked Devices", style = MaterialTheme.typography.titleMedium)
                                Text(
                                    devicesJson,
                                    style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace)
                                )
                            }
                        }
                    }
                    else -> {
                        ElevatedCard(modifier = Modifier.fillMaxWidth()) {
                            Column(
                                modifier = Modifier.padding(16.dp),
                                verticalArrangement = Arrangement.spacedBy(10.dp)
                            ) {
                                Text("Security Capabilities & Gates", style = MaterialTheme.typography.titleMedium)
                                Text(
                                    statusJson,
                                    style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace)
                                )
                                HorizontalDivider()
                                Text("OS Media Authorization", style = MaterialTheme.typography.titleSmall)
                                Text("Microphone: $micPerm", style = MaterialTheme.typography.bodySmall)
                                Text("Camera: $camPerm", style = MaterialTheme.typography.bodySmall)
                                OutlinedButton(onClick = onRefreshPerms) {
                                    Text("Refresh permission status")
                                }
                                HorizontalDivider()
                                Text(
                                    "Recovery: SLH-DSA-SHAKE-192s offline root with 7-day (604,800 s) owner veto window after authenticated notice receipt.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Button(onClick = {}, enabled = false) {
                                        Text("Send (Gates D & G Closed)")
                                    }
                                    OutlinedButton(onClick = onLock) {
                                        Text("Lock Vault")
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if (error != null) {
                Text(error, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
            }
        }
    }
}
