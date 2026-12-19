package io.tarssecureguard.companion

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import io.tarssecureguard.companion.ui.CompanionViewModel
import io.tarssecureguard.companion.ui.TsgApp
import io.tarssecureguard.companion.ui.TsgTheme

class MainActivity : ComponentActivity() {
    private val viewModel: CompanionViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            TsgTheme { TsgApp(viewModel) }
        }
    }
}