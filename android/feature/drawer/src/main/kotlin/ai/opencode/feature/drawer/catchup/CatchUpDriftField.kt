package ai.opencode.feature.drawer.catchup

import ai.opencode.core.motion.rememberReduceMotion
import ai.opencode.core.ui.OpenCodeTheme
import android.graphics.RuntimeShader
import android.view.accessibility.AccessibilityManager
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.displayCutout
import androidx.compose.foundation.layout.systemBars
import androidx.compose.foundation.layout.union
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableDoubleStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ShaderBrush
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.currentStateAsState
import kotlin.math.exp
import kotlin.math.floor
import kotlin.math.hypot
import kotlin.math.max
import kotlin.math.min
import kotlin.math.pow
import kotlin.math.sin

/**
 * The calm dot-matrix Drift field behind the Catch Up stack that blooms as the last card goes, an
 * AGSL [RuntimeShader]. Reduce Motion holds one still frame; the field pauses while the screen
 * isn't resumed. Draw it edge to edge: the stage centre comes from the system-bar and cutout insets
 * plus the header and footer.
 */
@Composable
fun CatchUpDriftFieldView(isFinished: Boolean, modifier: Modifier = Modifier) {
    val isStill = rememberReduceMotion() || rememberTouchExplorationEnabled()
    val isDark = OpenCodeTheme.colors.isDark
    val lifecycle by LocalLifecycleOwner.current.lifecycle.currentStateAsState()
    val isPaused = !lifecycle.isAtLeast(Lifecycle.State.RESUMED)
    val density = LocalDensity.current
    val insets = WindowInsets.systemBars.union(WindowInsets.displayCutout)
    val safeTop = insets.getTop(density)
    val safeBottom = insets.getBottom(density)

    val renderer = remember { CatchUpDriftRenderer() }
    var finishStart by remember { mutableStateOf<Double?>(null) }
    val now = remember { mutableDoubleStateOf(CatchUpDriftRenderer.clock()) }

    LaunchedEffect(isFinished) {
        finishStart = if (isFinished) CatchUpDriftRenderer.clock() else null
    }
    LaunchedEffect(isStill, isPaused) {
        if (isStill || isPaused) return@LaunchedEffect
        // A slow drift: 30 frames a second look the same as 60, so the field redraws only every
        // other frame or so (a little early, so 60 Hz lands on every second).
        val frameSeconds = 1.0 / CatchUpDriftRenderer.FRAMES_PER_SECOND
        while (true) {
            withFrameNanos { frameNanos ->
                val time = frameNanos / 1e9
                if (time - now.doubleValue >= frameSeconds - FRAME_SLACK_SECONDS) now.doubleValue = time
            }
        }
    }

    Canvas(modifier.clearAndSetSemantics {}) {
        val scale = density.density
        val (shader, frame) = renderer.update(
            widthPx = size.width,
            heightPx = size.height,
            scale = scale,
            now = now.doubleValue,
            finishStart = finishStart,
            isFinished = isFinished,
            isStill = isStill,
            isDark = isDark,
            safeTopPx = safeTop.toFloat(),
            safeBottomPx = safeBottom.toFloat(),
        )
        if (shader != null && android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.TIRAMISU) {
            drawRect(ShaderBrush(shader))
        } else if (frame != null) {
            drawDriftFallback(renderer, frame)
        }
    }
}

private const val FRAME_SLACK_SECONDS = 0.002


@Composable
internal fun rememberTouchExplorationEnabled(): Boolean {
    val context = LocalContext.current
    val manager = remember(context) { context.getSystemService(AccessibilityManager::class.java) }
    var enabled by remember(manager) { mutableStateOf(manager?.isTouchExplorationEnabled == true) }
    DisposableEffect(manager) {
        if (manager == null) return@DisposableEffect onDispose {}
        val listener = AccessibilityManager.TouchExplorationStateChangeListener { enabled = it }
        enabled = manager.isTouchExplorationEnabled
        manager.addTouchExplorationStateChangeListener(listener)
        onDispose { manager.removeTouchExplorationStateChangeListener(listener) }
    }
    return enabled
}
/** Owns the shader and its uniforms. */
internal class CatchUpDriftRenderer {
    private val shader: RuntimeShader? =
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.TIRAMISU) RuntimeShader(SHADER) else null
    private val startTime = clock()

    class DriftFrame(
        val pitchPx: Float,
        val columns: Int,
        val rows: Int,
        val originXPx: Float,
        val originYPx: Float,
        val scale: Float,
        val centreXPt: Float,
        val centreYPt: Float,
        val time: Float,
        val level: Float,
        val swell: Float,
        val finishTime: Float,
        val palette: FloatArray,
        val isDark: Boolean,
    )

    fun frame(
        widthPx: Float,
        heightPx: Float,
        scale: Float,
        now: Double,
        finishStart: Double?,
        isFinished: Boolean,
        isStill: Boolean,
        isDark: Boolean,
        safeTopPx: Float,
        safeBottomPx: Float,
    ): DriftFrame? {
        if (widthPx < 1 || heightPx < 1 || scale <= 0) return null
        val widthPt = widthPx / scale
        val heightPt = heightPx / scale
        val cols = floor(widthPt / PITCH_PT)
        val rows = floor(heightPt / PITCH_PT)
        val originXPt = (widthPt - cols * PITCH_PT) * 0.5f
        val originYPt = (heightPt - rows * PITCH_PT) * 0.5f

        val time = if (isStill) STILL_TIME else max(0.0, now - startTime).toFloat()
        val level: Float
        val swell: Float
        val finishTime: Float
        if (isFinished) {
            if (isStill) {
                level = FINISH_LEVEL
                swell = 0.65f
                finishTime = 0.6f
            } else {
                val tf = max(0.0, now - (finishStart ?: now)).toFloat()
                val k = min(1f, tf / 0.65f)
                val smooth = k * k * (3 - 2 * k)
                level = STACK_LEVEL + (FINISH_LEVEL - STACK_LEVEL) * smooth
                swell = min(1f, tf / 0.55f)
                finishTime = tf
            }
        } else {
            level = STACK_LEVEL
            swell = 0f
            finishTime = -1f
        }

        val stageTop = safeTopPx / scale + CatchUpMetrics.headerHeight.value
        val stageBottom = heightPt - (safeBottomPx / scale + CatchUpMetrics.footerHeight.value)
        val centreX = widthPt * 0.5f
        val centreY = (stageTop + stageBottom) * 0.5f

        return DriftFrame(
            pitchPx = PITCH_PT * scale,
            columns = cols.toInt(),
            rows = rows.toInt(),
            originXPx = originXPt * scale,
            originYPx = originYPt * scale,
            scale = scale,
            centreXPt = centreX,
            centreYPt = centreY,
            time = time,
            level = level,
            swell = swell,
            finishTime = finishTime,
            palette = if (isDark) DARK else LIGHT,
            isDark = isDark,
        )
    }

    fun update(
        widthPx: Float,
        heightPx: Float,
        scale: Float,
        now: Double,
        finishStart: Double?,
        isFinished: Boolean,
        isStill: Boolean,
        isDark: Boolean,
        safeTopPx: Float,
        safeBottomPx: Float,
    ): Pair<RuntimeShader?, DriftFrame?> {
        val frame = frame(widthPx, heightPx, scale, now, finishStart, isFinished, isStill, isDark, safeTopPx, safeBottomPx) ?: return null to null
        val shader = shader ?: return null to frame
        if (android.os.Build.VERSION.SDK_INT < android.os.Build.VERSION_CODES.TIRAMISU) return null to frame
        val palette = frame.palette
        shader.setFloatUniform("grid", frame.pitchPx, frame.columns.toFloat(), frame.rows.toFloat(), frame.scale)
        shader.setFloatUniform("origin", frame.originXPx, frame.originYPx, heightPx, if (frame.isDark) 1f else 0f)
        shader.setFloatUniform("look", frame.time, frame.level, frame.swell, frame.finishTime)
        shader.setFloatUniform("centre", frame.centreXPt, frame.centreYPt, 82f, 42f)
        shader.setFloatUniform("you", palette[0], palette[1], palette[2], 1f)
        shader.setFloatUniform("youCore", palette[3], palette[4], palette[5], 1f)
        shader.setFloatUniform("agent", palette[6], palette[7], palette[8], 1f)
        shader.setFloatUniform("agentCore", palette[9], palette[10], palette[11], 1f)
        return shader to frame
    }

    private var noiseKey: Int = 0
    private var noiseValues: FloatArray = FloatArray(0)
    private var warpValues: FloatArray = FloatArray(0)

    /** The drift noise and warp at time zero per cell, cached until the grid or centre moves. */
    fun fallbackNoise(frame: DriftFrame): Pair<FloatArray, FloatArray> {
        val key = listOf(
            frame.columns, frame.rows, frame.originXPx, frame.originYPx,
            frame.pitchPx, frame.scale, frame.centreXPt, frame.centreYPt,
        ).hashCode()
        if (key != noiseKey || noiseValues.size != frame.columns * frame.rows) {
            noiseKey = key
            noiseValues = FloatArray(frame.columns * frame.rows)
            warpValues = FloatArray(frame.columns * frame.rows)
            for (row in 0 until frame.rows) {
                for (col in 0 until frame.columns) {
                    val ptX = (frame.originXPx + (col + 0.5f) * frame.pitchPx) / frame.scale - frame.centreXPt
                    val ptY = (frame.originYPx + (row + 0.5f) * frame.pitchPx) / frame.scale - frame.centreYPt
                    val qx = ptX / 105f + 3.7f
                    val qy = ptY / 105f + 1.9f
                    val wx = driftFbm(qx, qy)
                    val wy = driftFbm(qx + 5.2f, qy)
                    val index = row * frame.columns + col
                    warpValues[index] = wx
                    noiseValues[index] = driftFbm(qx + 1.4f * wx, qy + 1.4f * wy)
                }
            }
        }
        return noiseValues to warpValues
    }

    companion object {
        /**
         * The field drifts over seconds, so it's drawn 30 times a second. Android draws it at the
         * screen's own density: a [RuntimeShader] brush has no cheaper lower-resolution target
         * short of an offscreen hardware renderer.
         */
        const val FRAMES_PER_SECOND = 30
        const val STACK_LEVEL = 0.28f
        const val FINISH_LEVEL = 0.56f
        const val STILL_TIME = 1.3f
        const val PITCH_PT = 3.5f

        /** The frame clock's base (`System.nanoTime`) in seconds. */
        fun clock(): Double = System.nanoTime() / 1e9

        /** Warm for you, cool for the agent (base, core). */
        val DARK = floatArrayOf(
            0.86f, 0.83f, 0.77f, 0.98f, 0.96f, 0.92f,
            0.70f, 0.75f, 0.84f, 0.92f, 0.95f, 1.0f,
        )
        val LIGHT = floatArrayOf(
            0.62f, 0.53f, 0.40f, 0.47f, 0.38f, 0.26f,
            0.40f, 0.47f, 0.58f, 0.24f, 0.31f, 0.43f,
        )

        /** `catchUpDriftFragment` (DotScopeShaders.metal), line for line in AGSL. */
        val SHADER = """
            uniform float4 grid;    // pitch (px), columns, rows, scale (px per pt)
            uniform float4 origin;  // first cell (px), view height (px), dark (0 or 1)
            uniform float4 look;    // time (s), level (0…1), swell (0…1), finish time (s, -1 before)
            uniform float4 centre;  // stage centre (pt.x, pt.y), title half-size (pt.w, pt.h)
            uniform float4 you;
            uniform float4 youCore;
            uniform float4 agent;
            uniform float4 agentCore;

            float driftHash(float2 p) {
              return fract(sin(dot(p, float2(127.1, 311.7))) * 43758.5453);
            }

            float driftNoise(float2 p) {
              float2 i = floor(p);
              float2 f = fract(p);
              float2 u = f * f * (3.0 - 2.0 * f);
              float a = driftHash(i);
              float b = driftHash(i + float2(1.0, 0.0));
              float c = driftHash(i + float2(0.0, 1.0));
              float d = driftHash(i + float2(1.0, 1.0));
              return mix(mix(a, b, u.x), mix(c, d, u.x), u.y);
            }

            float driftFbm(float2 p) {
              return 0.62 * driftNoise(p) + 0.38 * driftNoise(p * 2.03 + 7.1);
            }

            half4 main(float2 position) {
              float pitch = grid.x;
              float cols = grid.y;
              float rows = grid.z;
              float sc = grid.w;
              float2 g = (position - origin.xy) / pitch;
              float2 cell = floor(g);
              if (cell.x < 0.0 || cell.y < 0.0 || cell.x >= cols || cell.y >= rows) return half4(0.0);
              float2 ctr = origin.xy + (cell + 0.5) * pitch;
              float d = length(position - ctr);
              if (d > (look.w < 0.0 ? 0.36 : 0.52) * pitch + 0.5) return half4(0.0);
              bool dark = origin.w > 0.5;

              float2 pt = ctr / sc - centre.xy;
              float dist = length(pt);
              float t = look.x;
              float level = look.y;
              float swell = look.z;
              float tf = look.w;
              float breath = 0.5 + 0.5 * sin(6.2831853 * t / 3.8);

              // Offset from (0, 0) so the stage centre never sits in sin(0) = 0's trough.
              float2 q = pt / 105.0 + float2(3.7, 1.9);
              float2 w = float2(driftFbm(q + float2(0.0, t * 0.04)), driftFbm(q + float2(5.2, -t * 0.035)));
              float n = driftFbm(q + 1.4 * w + float2(t * 0.045, -t * 0.025));
              float I = 0.05 + 0.28 * pow(max(n, 0.0), 2.0) * (0.85 + 0.15 * breath);

              // A calm, gently pulsating radial aura on the All Caught Up screen.
              float pulse = swell * (0.55 + 0.45 * breath) * exp(-dist * dist / (2.0 * 195.0 * 195.0));
              I += 0.24 * pulse;

              float clearStrength = tf < 0.0 ? 0.0 : clamp(tf / 0.3, 0.0, 1.0);
              float e = length(pt / (centre.zw + float2(32.0, 24.0)));
              float clearing = mix(1.0, mix(0.55, 1.0, smoothstep(0.45, 1.15, e)), clearStrength);
              float P = clamp(I * level * clearing, 0.0, 1.0);
              float ratio = clamp(mix(w.x, 0.68, clamp(pulse * 0.8, 0.0, 0.55)), 0.0, 1.0);

              float a0 = dark ? 0.022 : 0.032;
              float top = dark ? 0.36 : 0.40;
              float alpha = a0 + (top - a0) * pow(max(P, 1e-5), dark ? 1.05 : 0.95);
              float rad = (0.24 + 0.13 * pow(max(P, 1e-5), 0.65)) * pitch;
              float cov = clamp((rad - d) + 0.5, 0.0, 1.0);
              float halo = 0.10 * P * P * exp(-max(d - rad, 0.0) / (0.12 * pitch)) * (1.0 - cov);
              alpha = alpha * cov + halo;

              float core = clamp(P * P * 1.1, 0.0, 0.9) * 0.5;
              float3 cy = mix(you.rgb, youCore.rgb, core);
              float3 ca = mix(agent.rgb, agentCore.rgb, core);
              float3 col = clamp(mix(ca, cy, ratio), 0.0, 1.0);
              return half4(half3(col * alpha), half(alpha));
            }
        """.trimIndent()
    }
}

// The drift shader's math on the canvas, for API levels without RuntimeShader. The noise field
// is static here (the shader's warp drifts slowly); breath, pulse and clearing still animate.
private fun DrawScope.drawDriftFallback(renderer: CatchUpDriftRenderer, frame: CatchUpDriftRenderer.DriftFrame) {
    val (noise, warp) = renderer.fallbackNoise(frame)
    val palette = frame.palette
    val breath = 0.5f + 0.5f * sin(6.2831853f * frame.time / 3.8f)
    val clearStrength = if (frame.finishTime < 0f) 0f else (frame.finishTime / 0.3f).coerceIn(0f, 1f)
    val a0 = if (frame.isDark) 0.022f else 0.032f
    val top = if (frame.isDark) 0.36f else 0.40f
    fun mix(a: Float, b: Float, t: Float) = a + (b - a) * t
    fun smoothstep(edge0: Float, edge1: Float, x: Float): Float {
        val t = ((x - edge0) / (edge1 - edge0)).coerceIn(0f, 1f)
        return t * t * (3f - 2f * t)
    }
    for (row in 0 until frame.rows) {
        for (col in 0 until frame.columns) {
            val index = row * frame.columns + col
            val cx = frame.originXPx + (col + 0.5f) * frame.pitchPx
            val cy = frame.originYPx + (row + 0.5f) * frame.pitchPx
            val ptX = cx / frame.scale - frame.centreXPt
            val ptY = cy / frame.scale - frame.centreYPt
            val dist = hypot(ptX, ptY)
            val pulse = frame.swell * (0.55f + 0.45f * breath) * exp(-dist * dist / (2f * 195f * 195f))
            val n = noise[index]
            val intensity = 0.05f + 0.28f * n * n * (0.85f + 0.15f * breath) + 0.24f * pulse
            val e = hypot(ptX / (82f + 32f), ptY / (42f + 24f))
            val clearing = mix(1f, mix(0.55f, 1f, smoothstep(0.45f, 1.15f, e)), clearStrength)
            val p = (intensity * frame.level * clearing).coerceIn(0f, 1f)
            if (p < 0.015f) continue
            val ratio = mix(warp[index], 0.68f, (pulse * 0.8f).coerceIn(0f, 0.55f)).coerceIn(0f, 1f)
            val alpha = a0 + (top - a0) * p.coerceAtLeast(1e-5f).pow(if (frame.isDark) 1.05f else 0.95f)
            val rad = (0.24f + 0.13f * p.coerceAtLeast(1e-5f).pow(0.65f)) * frame.pitchPx
            val core = (p * p * 1.1f).coerceIn(0f, 0.9f) * 0.5f
            fun channel(base: Int): Float {
                val you = mix(palette[base], palette[base + 3], core)
                val agent = mix(palette[base + 6], palette[base + 9], core)
                return mix(agent, you, ratio).coerceIn(0f, 1f)
            }
            drawCircle(
                color = Color(channel(0), channel(1), channel(2), alpha.coerceIn(0f, 1f)),
                radius = rad,
                center = Offset(cx, cy),
            )
        }
    }
}

private fun driftHash(x: Float, y: Float): Float {
    val s = sin(x * 127.1f + y * 311.7f) * 43758.5453f
    return s - floor(s)
}

private fun driftNoise(x: Float, y: Float): Float {
    val ix = floor(x)
    val iy = floor(y)
    val fx = x - ix
    val fy = y - iy
    val ux = fx * fx * (3f - 2f * fx)
    val uy = fy * fy * (3f - 2f * fy)
    val a = driftHash(ix, iy)
    val b = driftHash(ix + 1f, iy)
    val c = driftHash(ix, iy + 1f)
    val d = driftHash(ix + 1f, iy + 1f)
    return (a + (b - a) * ux) + ((c + (d - c) * ux) - (a + (b - a) * ux)) * uy
}

private fun driftFbm(x: Float, y: Float): Float =
    0.62f * driftNoise(x, y) + 0.38f * driftNoise(x * 2.03f + 7.1f, y * 2.03f + 7.1f)
