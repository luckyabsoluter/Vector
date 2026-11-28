package org.matrix.vector.legacy;

import java.lang.reflect.Executable;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.concurrent.ConcurrentHashMap;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XC_MethodReplacement;
import de.robv.android.xposed.XposedBridge;
import org.matrix.vector.impl.hooks.VectorLegacyCallback;

public class LegacyApiSupport<T extends Executable> {
    private static final Method BEFORE = callbackMethod("beforeHookedMethod");
    private static final Method AFTER = callbackMethod("afterHookedMethod");
    private static final Method REPLACE = replacementMethod();
    private static final ConcurrentHashMap<Class<?>, Integer> CALLBACK_OVERRIDES = new ConcurrentHashMap<>();
    private static final int HAS_BEFORE = 1;
    private static final int HAS_AFTER = 2;

    private static int callbackOverrides(Class<?> callbackClass) {
        int overrides = 0;
        for (Class<?> current = callbackClass; current != XC_MethodHook.class; current = current.getSuperclass()) {
            try {
                current.getDeclaredMethod("beforeHookedMethod", XC_MethodHook.MethodHookParam.class);
                overrides |= HAS_BEFORE;
            } catch (NoSuchMethodException ignored) {
            }
            try {
                current.getDeclaredMethod("afterHookedMethod", XC_MethodHook.MethodHookParam.class);
                overrides |= HAS_AFTER;
            } catch (NoSuchMethodException ignored) {
            }
            if (overrides == (HAS_BEFORE | HAS_AFTER)) break;
        }
        return overrides;
    }

    private static Method replacementMethod() {
        try {
            Method method = XC_MethodReplacement.class.getDeclaredMethod(
                    "replaceHookedMethod", XC_MethodHook.MethodHookParam.class);
            method.setAccessible(true);
            return method;
        } catch (ReflectiveOperationException e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    private static Method callbackMethod(String name) {
        try {
            Method method = XC_MethodHook.class.getDeclaredMethod(name, XC_MethodHook.MethodHookParam.class);
            method.setAccessible(true);
            return method;
        } catch (ReflectiveOperationException e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    private static void invokeCallback(Method method, XC_MethodHook callback, XC_MethodHook.MethodHookParam<?> param) throws Throwable {
        if (callback instanceof XC_MethodReplacement) {
            if (method == AFTER) return;
            try {
                param.setResult(REPLACE.invoke(callback, param));
            } catch (InvocationTargetException e) {
                param.setThrowable(e.getCause());
            }
            return;
        }
        Integer overrides = CALLBACK_OVERRIDES.get(callback.getClass());
        if (overrides == null) {
            overrides = callbackOverrides(callback.getClass());
            Integer previous = CALLBACK_OVERRIDES.putIfAbsent(callback.getClass(), overrides);
            if (previous != null) overrides = previous;
        }
        if ((overrides & (method == BEFORE ? HAS_BEFORE : HAS_AFTER)) == 0) return;
        try {
            method.invoke(callback, param);
        } catch (InvocationTargetException e) {
            throw e.getCause();
        }
    }

    private final XC_MethodHook.MethodHookParam<T> param;
    private final VectorLegacyCallback<T> callback;
    private final Object[] snapshot;

    private int beforeIdx;

    public LegacyApiSupport(VectorLegacyCallback<T> callback, Object[] legacySnapshot) {
        this.param = new XC_MethodHook.MethodHookParam<>();
        this.callback = callback;
        this.snapshot = legacySnapshot;
    }

    public void handleBefore() {
        syncronizeApi(param, callback, true);
        for (beforeIdx = 0; beforeIdx < snapshot.length; beforeIdx++) {
            try {
                var cb = (XC_MethodHook) snapshot[beforeIdx];
                invokeCallback(BEFORE, cb, param);
            } catch (Throwable t) {
                XposedBridge.log(t);
                param.setResult(null);
                param.returnEarly = false;
            }

            if (param.returnEarly) {
                beforeIdx++;
                break;
            }
        }
        syncronizeApi(param, callback, false);
    }

    public void handleAfter() {
        syncronizeApi(param, callback, true);
        for (int afterIdx = beforeIdx - 1; afterIdx >= 0; afterIdx--) {
            Object lastResult = param.getResult();
            Throwable lastThrowable = param.getThrowable();
            try {
                var cb = (XC_MethodHook) snapshot[afterIdx];
                invokeCallback(AFTER, cb, param);
            } catch (Throwable t) {
                XposedBridge.log(t);
                if (lastThrowable == null) {
                    param.setResult(lastResult);
                } else {
                    param.setThrowable(lastThrowable);
                }
            }
        }
        syncronizeApi(param, callback, false);
    }

    private void syncronizeApi(XC_MethodHook.MethodHookParam<T> param, VectorLegacyCallback<T> callback, boolean forward) {
        if (forward) {
            param.method = callback.getMethod();
            param.thisObject = callback.getThisObject();
            param.args = callback.getArgs();
            param.result = callback.getResult();
            param.throwable = callback.getThrowable();
            param.returnEarly = callback.isSkipped();
        } else {
            callback.setThisObject(param.thisObject);
            callback.setArgs(param.args);

            // Only write the result/throwable back if the legacy module explicitly skipped execution
            if (param.returnEarly) {
                if (param.throwable != null) {
                    callback.setThrowable(param.throwable);
                } else {
                    callback.setResult(param.result);
                }
            }
        }
    }
}
