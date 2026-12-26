# Writes Lockdown.xcodeproj. Needed only when files or settings are added:
#   gem install xcodeproj && ruby project.rb
require 'fileutils'
require 'xcodeproj'

Dir.chdir(__dir__)
FileUtils.rm_rf('Lockdown.xcodeproj')
project = Xcodeproj::Project.new('Lockdown.xcodeproj')
app = project.new_target(:application, 'Lockdown', :ios, '18.0', nil, :swift)
app.frameworks_build_phase.clear # Swift links what it imports
project.frameworks_group.clear
group = project.main_group.new_group('Lockdown', 'Lockdown')
Dir['Lockdown/*'].sort.each do |f|
  ref = group.new_file(File.basename(f))
  case File.extname(f)
  when '.swift' then app.source_build_phase.add_file_reference(ref)
  when '.xcassets', '.xcprivacy' then app.resources_build_phase.add_file_reference(ref)
  end
end

kit = project.new(Xcodeproj::Project::Object::XCLocalSwiftPackageReference)
kit.relative_path = 'LockdownKit'
project.root_object.package_references << kit
product = project.new(Xcodeproj::Project::Object::XCSwiftPackageProductDependency)
product.product_name = 'LockdownKit'
app.package_product_dependencies << product
file = project.new(Xcodeproj::Project::Object::PBXBuildFile)
file.product_ref = product
app.frameworks_build_phase.files << file

signing = project.main_group.new_file('Signing.xcconfig')
app.build_configurations.each do |c|
  c.base_configuration_reference = signing
  c.build_settings.merge!(
    'PRODUCT_NAME' => '$(TARGET_NAME)', 'MARKETING_VERSION' => '0.1.0', 'CURRENT_PROJECT_VERSION' => '1',
    'SWIFT_VERSION' => '6.0', 'TARGETED_DEVICE_FAMILY' => '1', 'CODE_SIGN_STYLE' => 'Automatic', 'CODE_SIGN_ENTITLEMENTS' => 'Lockdown/Lockdown.entitlements',
    'ASSETCATALOG_COMPILER_APPICON_NAME' => 'AppIcon', 'ASSETCATALOG_COMPILER_GLOBAL_ACCENT_COLOR_NAME' => 'AccentColor',
    'GENERATE_INFOPLIST_FILE' => 'YES', 'INFOPLIST_KEY_CFBundleDisplayName' => 'Lockdown',
    'INFOPLIST_KEY_NSFaceIDUsageDescription' => 'Your face confirms each approval.',
    'INFOPLIST_KEY_NSCameraUsageDescription' => 'The camera reads the code that your computer shows.',
    'INFOPLIST_KEY_UILaunchScreen_Generation' => 'YES', 'INFOPLIST_KEY_UIApplicationSceneManifest_Generation' => 'YES',
    'INFOPLIST_KEY_UISupportedInterfaceOrientations' => 'UIInterfaceOrientationPortrait', 'INFOPLIST_KEY_ITSAppUsesNonExemptEncryption' => 'NO'
  )
  %w[PRODUCT_BUNDLE_IDENTIFIER DEVELOPMENT_TEAM CODE_SIGN_IDENTITY[sdk=iphoneos*]].each { |k| c.build_settings.delete(k) }
end
project.save
scheme = Xcodeproj::XCScheme.new
scheme.add_build_target(app)
scheme.set_launch_target(app)
scheme.save_as(project.path, 'Lockdown', true)
