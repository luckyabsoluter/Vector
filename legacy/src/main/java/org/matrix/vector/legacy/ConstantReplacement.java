package org.matrix.vector.legacy;

import de.robv.android.xposed.XC_MethodReplacement;

public final class ConstantReplacement extends XC_MethodReplacement {
    private final Object result;

    public ConstantReplacement(int priority, Object result) {
        super(priority);
        this.result = result;
    }

    @Override
    protected Object replaceHookedMethod(MethodHookParam param) {
        return result;
    }
}
