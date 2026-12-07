import { UIAbility } from '@kit.AbilityKit';
import { window } from '@kit.ArkUI';

export default class CheckAbility extends UIAbility {
  onWindowStageCreate(stage: window.WindowStage): void {
    stage.loadContent('pages/Index');
  }
}
