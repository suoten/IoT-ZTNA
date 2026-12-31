import { createRouter, createWebHistory } from 'vue-router'
import type { RouteRecordRaw } from 'vue-router'

const routes: RouteRecordRaw[] = [
  {
    path: '/login',
    name: 'Login',
    component: () => import('@/views/Login.vue'),
    meta: { title: '登录', public: true },
  },
  {
    path: '/',
    component: () => import('@/layouts/MainLayout.vue'),
    redirect: '/dashboard',
    children: [
      {
        path: 'dashboard',
        name: 'Dashboard',
        component: () => import('@/views/Dashboard.vue'),
        meta: { title: '仪表盘' },
      },
      {
        path: 'devices',
        name: 'Devices',
        component: () => import('@/views/Devices.vue'),
        meta: { title: '设备管理' },
      },
      {
        path: 'certificates',
        name: 'Certificates',
        component: () => import('@/views/Certificates.vue'),
        meta: { title: '证书管理' },
      },
      {
        path: 'policies',
        name: 'Policies',
        component: () => import('@/views/Policies.vue'),
        meta: { title: '策略管理' },
      },
      {
        path: 'alerts',
        name: 'Alerts',
        component: () => import('@/views/Alerts.vue'),
        meta: { title: '告警中心' },
      },
      {
        path: 'behavior',
        name: 'Behavior',
        component: () => import('@/views/Behavior.vue'),
        meta: { title: '行为检测' },
      },
      {
        path: 'audit',
        name: 'Audit',
        component: () => import('@/views/Audit.vue'),
        meta: { title: '安全审计' },
      },
      {
        path: 'settings',
        name: 'Settings',
        component: () => import('@/views/Settings.vue'),
        meta: { title: '系统设置' },
      },
      {
        path: 'users',
        name: 'Users',
        component: () => import('@/views/Users.vue'),
        meta: { title: '用户管理', roles: ['admin'] },
      },
      {
        path: 'approvals',
        name: 'Approvals',
        component: () => import('@/views/Approvals.vue'),
        meta: { title: '策略审批' },
      },
      {
        path: 'models',
        name: 'Models',
        component: () => import('@/views/Models.vue'),
        meta: { title: '模型管理' },
      },
      {
        path: 'dataplane',
        name: 'Dataplane',
        component: () => import('@/views/Dataplane.vue'),
        meta: { title: '数据面监控' },
      },
      {
        path: 'rego',
        name: 'RegoPolicy',
        component: () => import('@/views/RegoPolicy.vue'),
        meta: { title: 'Rego 策略引擎' },
      },
    ],
  },
]

const router = createRouter({
  history: createWebHistory(),
  routes,
})

// FE-04: 解析 JWT exp，判断令牌是否已过期
function isTokenExpired(token: string): boolean {
  try {
    const payload = JSON.parse(atob(token.split('.')[1] || ''))
    if (!payload.exp) return true
    // 提前 60 秒判定过期
    return payload.exp * 1000 <= Date.now() + 60_000
  } catch {
    return true
  }
}

function clearAuth() {
  localStorage.removeItem('ztna_token')
  localStorage.removeItem('ztna_role')
  localStorage.removeItem('ztna_user')
}

// 路由守卫：未登录 / 令牌过期跳转到登录页；FE-04: 按角色限制访问
router.beforeEach((to, _from, next) => {
  const token = localStorage.getItem('ztna_token')
  // 公开页面直接放行
  if (to.meta.public) {
    // 已登录时访问登录页，跳转首页
    if (token && !isTokenExpired(token) && to.name === 'Login') {
      next('/dashboard')
    } else {
      if (token && isTokenExpired(token)) clearAuth()
      next()
    }
    return
  }
  // 未登录或令牌过期 → 登录页
  if (!token) {
    next('/login')
    return
  }
  if (isTokenExpired(token)) {
    clearAuth()
    next('/login')
    return
  }
  // FE-04: 角色权限守卫（meta.roles）
  const roles = to.meta.roles as string[] | undefined
  if (roles && roles.length > 0) {
    const role = localStorage.getItem('ztna_role')
    if (!role || !roles.includes(role)) {
      // 无权限时回落到仪表盘
      next('/dashboard')
      return
    }
  }
  next()
})

export default router
