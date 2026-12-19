package main

import "github.com/HP-jh/TarsSecureGuard/internal/state"

// 配置类型族别名（ADR-0013 A 案）：真实定义在 internal/state，
// 根包保留原名，全部调用点零改动。新增配置字段请改 internal/state。

type AuditCfg = state.AuditCfg
type CSPConfig = state.CSPConfig
type ChainOptimization = state.ChainOptimization
type CloudCfg = state.CloudCfg
type ClientIdentity = state.ClientIdentity
type Config = state.Config
type ConnectorInstance = state.ConnectorInstance
type CustomAgentDef = state.CustomAgentDef
type CustomTool = state.CustomTool
type DirectCfg = state.DirectCfg
type ExtServer = state.ExtServer
type FirewallCfg = state.FirewallCfg
type GKRule = state.GKRule
type GatekeeperCfg = state.GatekeeperCfg
type GroupCfg = state.GroupCfg
type MTLSConfig = state.MTLSConfig
type GatewayPolicyCfg = state.GatewayPolicyCfg
type KeypointCfg = state.KeypointCfg
type KeypointOverride = state.KeypointOverride
type CanvasCfg = state.CanvasCfg
type CanvasFlow = state.CanvasFlow
type CanvasSchedule = state.CanvasSchedule
type CanvasNode = state.CanvasNode
type CanvasEdge = state.CanvasEdge
type ModelAlias = state.ModelAlias
type ModelLibraryCfg = state.ModelLibraryCfg
type OAuthCfg = state.OAuthCfg
type PermTierCfg = state.PermTierCfg
type Persona = state.Persona
type PersonaModelPrefs = state.PersonaModelPrefs
type PersonaState = state.PersonaState
type Pricing = state.Pricing
type ProviderOverride = state.ProviderOverride
type ResourceStrategy = state.ResourceStrategy
type SidecarPin = state.SidecarPin
type TenantCfg = state.TenantCfg
type TenantQuota = state.TenantQuota
type TenantRateLimit = state.TenantRateLimit
type TenantRouter = state.TenantRouter
type TenantsCfg = state.TenantsCfg
type TripwireCfg = state.TripwireCfg
type User = state.User
type V32Config = state.V32Config
type V33Config = state.V33Config
type V34Config = state.V34Config
type V35Config = state.V35Config
type V38Config = state.V38Config
type V3Config = state.V3Config
type V4101Config = state.V4101Config
