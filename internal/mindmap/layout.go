package mindmap

import "math"

const (
	layerGapY   = 175.0
	layerGapZ   = 150.0
	siblingGapX = 245.0
)

// Layout 为所有未固定（Pinned=false）的节点分配确定性的 3D 分层坐标。
// 同层按文档顺序沿 X 轴居中排开，层间沿 Y 轴向下、Z 轴向深处偏移，形成 3D 阶梯。
func Layout(doc *Document) {
	if doc == nil {
		return
	}
	byLayer := make([][]int, MaxLayers)
	for i := range doc.Nodes {
		n := &doc.Nodes[i]
		if n.Pinned {
			continue
		}
		if n.Layer < 0 || n.Layer >= MaxLayers {
			n.Layer = 0
		}
		byLayer[n.Layer] = append(byLayer[n.Layer], i)
	}
	for layer, idxs := range byLayer {
		n := len(idxs)
		if n == 0 {
			continue
		}
		center := float64(n-1) / 2
		for pos, idx := range idxs {
			node := &doc.Nodes[idx]
			node.X = math.Round((float64(pos)-center)*siblingGapX*10) / 10
			node.Y = math.Round(float64(layer)*layerGapY*10) / 10
			node.Z = math.Round(float64(layer)*layerGapZ*10) / 10
		}
	}
}

// Reposition 把节点定位到指定层并更新未固定坐标（供保存单节点时调用）。
func Reposition(doc *Document, nodeID string, layer int) {
	if doc == nil {
		return
	}
	idx := doc.NodeIndex(nodeID)
	if idx < 0 {
		return
	}
	if layer < 0 || layer >= MaxLayers {
		layer = 0
	}
	doc.Nodes[idx].Layer = layer
	Layout(doc)
}
